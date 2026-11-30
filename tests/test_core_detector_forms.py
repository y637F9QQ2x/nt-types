"""The extended FS/GS decoder: SIMD/VEX moves, LOCK/HLE, bit operations, more integer forms, indexed and
kernel-mode classification, pointer typing from the layout and bitfield naming."""

import pytest

from nt_types.core import detector as D

FIELDS = D.SegmentFields()


def decode(code, arch):
    return D.decode_segment_access(bytes.fromhex(code), arch)


@pytest.mark.parametrize("arch, code, mnemonic, operation, width, register, length", [
    # SSE (legacy encoding, mandatory prefixes)
    ("x86", "640f100530000000", "movups", "load", 16, "xmm0", 8),
    ("x86", "640f110d30000000", "movups", "store", 16, "xmm1", 8),
    ("x64", "65660f6f042560000000", "movdqa", "load", 16, "xmm0", 10),
    ("x64", "65f30f6f0c2568000000", "movdqu", "load", 16, "xmm1", 10),
    ("x64", "65f30f7f0c2568000000", "movdqu", "store", 16, "xmm1", 10),
    ("x64", "6566480f6e042560000000", "movq", "load", 8, "xmm0", 11),
    ("x64", "65660f6e042568000000", "movd", "load", 4, "xmm0", 10),
    ("x86", "640f6e0530000000", "movd", "load", 4, "mm0", 8),
    ("x86", "640f7f0530000000", "movq", "store", 8, "mm0", 8),
    ("x64", "65f30f7e042560000000", "movq", "load", 8, "xmm0", 10),
    ("x64", "65660fd6042560000000", "movq", "store", 8, "xmm0", 10),
    ("x64", "65f30f10042568000000", "movss", "load", 4, "xmm0", 10),
    ("x64", "65f20f11042568000000", "movsd", "store", 8, "xmm0", 10),
    ("x64", "65440f28042560000000", "movaps", "load", 16, "xmm8", 10),
    ("x64", "65660fe7042560000000", "movntdq", "store", 16, "xmm0", 10),
    # AVX (VEX)
    ("x64", "65c5fa6f042560000000", "vmovdqu", "load", 16, "xmm0", 10),
    ("x64", "65c5fe6f042560000000", "vmovdqu", "load", 32, "ymm0", 10),
    ("x64", "65c4e1f96e042560000000", "vmovq", "load", 8, "xmm0", 11),
    ("x64", "65c5f97e042568000000", "vmovd", "store", 4, "xmm0", 10),
    ("x64", "65c57a6f042560000000", "vmovdqu", "load", 16, "xmm8", 10),
    ("x86", "64c5f97e0530000000", "vmovd", "store", 4, "xmm0", 9),
    # integer forms
    ("x64", "65486304256800000000", "movsxd", "load", 4, "rax", 9),
    ("x86", "f3640fb80530000000", "popcnt", "read", 4, "eax", 9),
    ("x86", "f3640fbc0530000000", "tzcnt", "read", 4, "eax", 9),
    ("x86", "640f38f00530000000", "movbe", "load", 4, "eax", 9),
    ("x86", "640f38f10530000000", "movbe", "store", 4, "eax", 9),
    ("x86", "6469053400000010000000", "imul", "read", 4, "eax", 11),
    ("x86", "640fa4053400000004", "shld", "modify", 4, "eax", 9),
    ("x86", "640fad0534000000", "shrd", "modify", 4, "eax", 8),
    ("x86", "64d32534000000", "shl", "modify", 4, "cl", 7),
    ("x86", "64d03d34000000", "sar", "modify", 1, None, 7),
    ("x86", "640f940534000000", "sete", "store", 1, None, 8),
    ("x64", "65480f44042560000000", "cmove", "load", 8, "rax", 10),
    ("x64", "65480fc3042568000000", "movnti", "store", 8, "rax", 10),
    ("x86", "64f61d34000000", "neg", "modify", 1, None, 7),
    ("x86", "64f72534000000", "mul", "read", 4, None, 7),
    ("x86", "64fe0d34000000", "dec", "modify", 1, None, 7),
    ("x86", "640fb00d34000000", "cmpxchg", "modify", 1, "cl", 8),
    # LOCK on read-modify-write forms, XACQUIRE/XRELEASE with LOCK
    ("x86", "f064ff0530000000", "inc", "modify", 4, None, 8),
    ("x86", "64f00fc10530000000", "xadd", "modify", 4, "eax", 9),
    ("x86", "f064830d3400000001", "or", "modify", 4, None, 9),
    ("x86", "f0640fab0534000000", "bts", "modify", 4, "eax", 9),
    ("x86", "f064f71534000000", "not", "modify", 4, None, 8),
    ("x86", "f2f064ff0530000000", "inc", "modify", 4, None, 9),
    ("x86", "f3f064870534000000", "xchg", "modify", 4, "eax", 9),
])
def test_decoded_forms(arch, code, mnemonic, operation, width, register, length):
    access = decode(code, arch)
    assert access is not None, code
    assert (access.mnemonic, access.operation, access.width, access.register, access.length) == \
           (mnemonic, operation, width, register, length)
    assert access.lock == ("f0" in code[:6])


@pytest.mark.parametrize("arch, code", [
    ("x86", "f0648b0530000000"),  # lock mov: #UD
    ("x86", "f0640fa30530000000"),  # lock bt (read only)
    ("x86", "f0643b0530000000"),  # lock cmp
    ("x86", "f0648f0530000000"),  # lock pop
    ("x86", "f364ff0530000000"),  # rep inc
    ("x86", "640fb80530000000"),  # 0F B8 without F3 (jmpe)
    ("x86", "f2640f38f00530000000"),  # crc32, not movbe
    ("x86", "64630530000000"),  # arpl in 32-bit mode
    ("x86", "64c5053000"),  # C5 with mod != 3 in 32-bit mode is LDS, not VEX
    ("x64", "65c4e2790f042560000000"),  # VEX map 0F38
    ("x64", "65c4e1"),  # truncated VEX
    ("x64", "65c5"),  # lone C5
    ("x64", "6548c5fa6f042560000000"),  # REX before VEX
    ("x64", "65c5f86f042560000000"),  # VEX form of an MMX move does not exist
    ("x64", "65c5fa5f042560000000"),  # VEX opcode outside the move table
    ("x64", "65c5fa6fc0"),  # register operand
    ("x86", "640f0d0530000000"),  # prefetchw: no data access
    ("x86", "640f1f0530000000"),  # nop with a memory operand
    ("x86", "64fe1534000000"),  # FE /2 is undefined
    ("x86", "640fba053000000005"),  # 0F BA /0 is undefined
    ("x86", "640f38"),  # truncated three-byte opcode
    ("x86", "640f38000530000000"),  # pshufb (MMX): not a move
])
def test_rejected_forms(arch, code):
    assert decode(code, arch) is None


@pytest.mark.parametrize("code, immediate", [
    ("64833d34000000ff", 0xFFFFFFFF),  # cmp dword fs:[34h], -1 (sign-extended)
    ("6466813d34000000ffff", 0xFFFF),
    ("64803d3400000080", 0x80),
    ("64c7053400000078563412", 0x12345678),
    ("648b0534000000", None),
])
def test_immediates(code, immediate):
    assert decode(code, "x86").immediate == immediate


def test_simd_loads_are_classified_but_never_typed():
    access = decode("65f30f6f042560000000", "x64")  # movdqu xmm0, gs:[60h]
    reference = D.classify(access, 64, fields=FIELDS)
    assert reference.field == "ProcessEnvironmentBlock" and reference.type_name is None
    assert reference.kind == "teb_field"


def test_cmov_of_the_peb_pointer_is_a_pointer_load():
    reference = D.classify(decode("65480f44042560000000", "x64"), 64, fields=FIELDS)
    assert (reference.kind, reference.type_name) == ("peb_pointer", "PEB64*")


@pytest.mark.parametrize("code, arch, kind, type_name, field", [
    ("65488b042518000000", "x64", "kpcr_pointer", "KPCR64*", "Self"),
    ("65488b042520000000", "x64", "prcb_pointer", "KPRCB64*", "CurrentPrcb"),
    ("65488b042588010000", "x64", "thread_pointer", "_KTHREAD*", "Prcb.CurrentThread"),
    ("65488b042590010000", "x64", "field", "_KTHREAD*", "Prcb.NextThread"),
    ("64a11c000000", "x86", "kpcr_pointer", "KPCR32*", "SelfPcr"),
    ("64a120000000", "x86", "prcb_pointer", "KPRCB32*", "Prcb"),
    ("64a124010000", "x86", "thread_pointer", "_KTHREAD*", "PrcbData.CurrentThread"),
    ("648a0d51000000", "x86", "field", None, "Number"),
    ("65480fb6042550000000", "x64", "field", None, "Irql"),
])
def test_kernel_mode_classification(code, arch, kind, type_name, field):
    access = decode(code, arch)
    reference = D.classify(access, D.arch_bitness(arch), fields=FIELDS, mode="kernel")
    assert (reference.kind, reference.type_name, reference.field) == (kind, type_name, field)
    assert reference.structure == f"KPCR{D.arch_bitness(arch)}"


def test_kernel_mode_without_field_names():
    reference = D.classify(decode("65488b042588010000", "x64"), 64, mode="kernel")
    assert reference.kind == "thread_pointer" and reference.field is None and reference.type_name is None


def test_user_mode_pointer_members_are_typed_from_the_layout():
    active = D.classify(decode("65488b0425c0170000", "x64"), 64, fields=FIELDS)  # TEB.ActiveFrame
    assert (active.kind, active.type_name) == ("teb_field", "TEB_ACTIVE_FRAME64*")
    seh = D.classify(decode("64a100000000", "x86"), 32, fields=FIELDS)  # fs:[0]
    assert seh.type_name == "EXCEPTION_REGISTRATION_RECORD32*"
    tls = D.classify(decode("65488b042558000000", "x64"), 64, fields=FIELDS)  # void** member: not a struct
    assert tls.type_name is None
    partial = D.classify(decode("658b042560000000", "x64"), 64, fields=FIELDS)  # 4 bytes of the PEB pointer
    assert partial.type_name is None
    store = D.classify(decode("6548890c25c0170000", "x64"), 64, fields=FIELDS)  # a store is never typed
    assert store.type_name is None


def test_indexed_operands():
    access = decode("648b048d100e0000", "x86")  # mov eax, fs:[ecx*4+0E10h] (TlsGetValue)
    reference = D.classify(access, 32, fields=FIELDS)
    assert (reference.kind, reference.field, reference.index) == ("indexed", "TlsSlots[ecx]", "ecx")
    exact = D.classify(access, 32, fields=FIELDS, index_value=3)
    assert (exact.kind, exact.field, exact.offset) == ("teb_field", "TlsSlots[3]", 0xE1C)
    assert D.classify(access, 32) is None  # no field names, no array to name
    assert D.classify(decode("648b044d100e0000", "x86"), 32, fields=FIELDS) is None  # scale 2 != element size 4
    assert D.classify(decode("648b048d34000000", "x86"), 32, fields=FIELDS) is None  # LastErrorValue is no array
    based = decode("648b84880c0e0000", "x86")  # mov eax, fs:[eax+ecx*4+0E0Ch]
    assert D.classify(based, 32, fields=FIELDS) is None  # base value unknown
    assert D.classify(based, 32, fields=FIELDS, base_value=4).field == "TlsSlots[ecx]"
    x64 = decode("65488b04c580140000", "x64")  # mov rax, gs:[rax*8+1480h]
    assert D.classify(x64, 64, fields=FIELDS).field == "TlsSlots[rax]"


def test_bitfield_naming():
    def bits(code, arch="x64"):
        return D.classify(decode(code, arch), D.arch_bitness(arch), fields=FIELDS).bits

    assert bits("65f60425ee17000004") == ("HasFiberData",)
    assert bits("65f60425ee17000005") == ("SafeThunkCall", "HasFiberData")
    assert bits("65f60425ef17000004") == ("InitialThread",)  # bit 2 of the high byte is bit 10
    assert bits("65f604253400000001") == ()  # LastErrorValue has no bitfields
    assert bits("650fba2425ee17000012") == ()  # bit 18 of the dword is outside SameTebFlags
    assert bits("650fba2425ee17000001") == ("InDebugPrint",)
    assert bits("658b042568000000") == ()  # no immediate
    assert bits("64f6052800000001", "x86") == ()  # PEB is not in the TEB; fs:[28h] is ActiveRpcHandle
    peb = D.SegmentFields(("TEB32", "TEB64"))
    access = decode("65f60425ee17000004", "x64")
    assert D.classify(access, 64, fields=peb).bits == ("HasFiberData",)


def test_segment_fields_errors_and_sizes():
    assert FIELDS.size(64, "kernel") == 0xD080 and FIELDS.size(32, "kernel") == 0x65B8
    assert FIELDS.size(64) == 0x1878
    teb = D.TebFields()
    with pytest.raises(ValueError):
        teb.describe(0, 64, "kernel")  # TebFields knows only the TEB
    with pytest.raises(ValueError):
        teb.size(16)
    with pytest.raises(ValueError):
        FIELDS.describe(0, 16)
    assert FIELDS.member("NoSuchMember", 64) is None
    assert FIELDS.array_at(0x34, 32) is None


def test_structure_for_and_modes():
    assert D.structure_for(32) == "TEB32" and D.structure_for(64, "kernel") == "KPCR64"
    with pytest.raises(ValueError):
        D.structure_for(16)
    with pytest.raises(ValueError):
        D.structure_for(64, "hypervisor")
    with pytest.raises(ValueError):
        D.classify(decode("64a130000000", "x86"), 32, mode="hypervisor")
    assert D.MODES == ("user", "kernel")


def test_detect_peb_access_ignores_other_pointer_types():
    assert D.detect_peb_access(bytes.fromhex("65488b0425c0170000"), "x64") is None  # ActiveFrame
    assert D.detect_peb_access(bytes.fromhex("65488b042560000000"), "x64") == "PEB64*"
