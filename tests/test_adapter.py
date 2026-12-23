"""Direct unit tests of bn_adapter helpers that tests/test_plugin.py exercises only end to end."""

import struct
from types import SimpleNamespace

import binaryninja as bn
import pytest

import synth
from nt_types import bn_adapter as A


def _il(operation=None, **fields):
    return SimpleNamespace(operation=SimpleNamespace(name=operation) if operation else None, **fields)


# --------------------------------------------------------------------------- strings


def test_string_at_reads_a_nul_terminated_ascii_name():
    view = bn.BinaryView(b"\x00" * 0x100, start=0x1000)
    view._write(0x1010, b"NtClose\x00tail")
    assert A._string_at(view, 0x1010) == "NtClose"
    assert A._string_at(view, 0x1000) is None  # starts with NUL: no name
    assert A._string_at(view, 0x5000) is None  # outside the view


def test_string_at_falls_back_to_raw_bytes_and_rejects_non_ascii():
    class NoStrings(bn.BinaryView):
        def get_string_at(self, addr, partial=False):
            raise RuntimeError("no string here")

    view = NoStrings(b"\x00" * 0x100, start=0x1000)
    view._write(0x1020, b"RtlFreeHeap\x00")
    view._write(0x1040, b"N\xe9\x00")
    assert A._string_at(view, 0x1020) == "RtlFreeHeap"
    assert A._string_at(view, 0x1040) is None
    assert A._string_at(view, 0x10F8) is None  # no terminator before the end


def test_string_at_survives_a_view_that_raises_on_bad_addresses():
    class Raising(bn.BinaryView):
        def get_string_at(self, addr, partial=False):
            return None

        def read(self, addr, length):
            if addr < 0:
                raise ValueError("negative address")
            return super().read(addr, length)

    assert A._string_at(Raising(b"\x00" * 0x10, start=0x1000), -8) is None


@pytest.mark.parametrize("bits", [32, 64])
def test_ansi_string_name_honours_the_length_field(bits):
    view = bn.BinaryView(b"\x00" * 0x100, start=0x1000, arch="x86" if bits == 32 else "x86_64")
    view._write(0x1060, b"NtCloseExtra\x00")
    header = struct.pack("<HHI", 7, 13, 0x1060) if bits == 32 else struct.pack("<HHIQ", 7, 13, 0, 0x1060)
    view._write(0x1040, header)
    assert A._ansi_string_name(view, 0x1040, bits) == "NtClose"


def test_ansi_string_name_rejects_short_or_empty_structures():
    view = bn.BinaryView(b"\x00" * 0x20, start=0x1000)
    assert A._ansi_string_name(view, 0x1018, 64) is None  # fewer than 16 bytes left
    view._write(0x1000, struct.pack("<HHIQ", 4, 4, 0, 0x1010))  # the buffer holds no text
    assert A._ansi_string_name(view, 0x1000, 64) is None


@pytest.mark.parametrize("buffer", [0, 0x1010])
def test_ansi_string_name_with_length_0_is_empty_not_unreadable(buffer):
    view = bn.BinaryView(b"\x00" * 0x20, start=0x1000)
    view._write(0x1010, b"NtClose\x00")
    view._write(0x1000, struct.pack("<HHIQ", 0, 8, 0, buffer))
    assert A._ansi_string_name(view, 0x1000, 64) == ""


# --------------------------------------------------------------------------- constants


def test_pointer_constant_accepts_constants_imports_and_externs_only():
    assert A._pointer_constant(_il("MLIL_CONST_PTR", constant=0x1050)) == 0x1050
    assert A._pointer_constant(_il("MLIL_IMPORT", constant=0x2000)) == 0x2000
    assert A._pointer_constant(_il("MLIL_EXTERN_PTR", constant=0x3000)) == 0x3000
    assert A._pointer_constant(_il("MLIL_VAR", value=SimpleNamespace(value=0x1050))) is None
    assert A._pointer_constant(_il("MLIL_ADDRESS_OF", src="var_10")) is None
    assert A._pointer_constant(SimpleNamespace(constant=0x40)) == 0x40  # no operation: the constant decides
    assert A._pointer_constant(None) is None
    assert A._pointer_constant(_il("MLIL_CONST", constant=True)) is None  # a bool is not an address


def test_pointer_constant_keeps_the_sign_and_the_resolver_masks_it():
    """MLIL sign-extends a constant: an upper-half x86 address arrives negative and is masked to the bitness."""
    negative = 0x80001050 - (1 << 32)
    assert A._pointer_constant(_il("MLIL_CONST_PTR", constant=negative)) == negative
    view = bn.BinaryView(b"\x00" * 0x100, start=0x80001000, arch="x86")
    view.symbols.append(bn.Symbol(bn.SymbolType.ImportAddressSymbol, 0x80001090, "GetProcAddress"))
    view._write(0x80001050, b"NtClose\x00")
    func = view.add_fake_function(0x80001000, [(0x80001000, b"\x90" * 4)], name="resolve", user_name=True)
    call = SimpleNamespace(operation=SimpleNamespace(name="MLIL_CALL"), address=0x80001000,
                           dest=_il("MLIL_IMPORT", constant=0x80001090),
                           params=[_il("MLIL_CONST", constant=0), _il("MLIL_CONST_PTR", constant=negative)],
                           output=[bn.Variable("eax_1")])
    func.mlil = SimpleNamespace(instructions=[call])
    resolved = A.type_resolved_pointers(view, view.functions, 32)
    assert (resolved.calls, resolved.typed) == (1, 1)
    assert resolved.nonconstant_names == resolved.unknown_exports == resolved.ordinal_names == 0


# --------------------------------------------------------------------------- view properties


@pytest.mark.parametrize("arch, address_size, expected", [
    ("x86", None, 32), ("x86_64", None, 64), ("aarch64", 8, 64), ("armv7", 4, 32), ("thumb2", 4, 32),
    ("mips32", 4, 32), ("ppc64", 8, 64), ("msp430", 2, None),
])
def test_view_bitness_for_other_architectures(arch, address_size, expected):
    view = bn.BinaryView(b"\x00" * 0x10, arch=arch, address_size=address_size)
    assert A.view_bitness(view) == expected


def test_view_bitness_without_an_architecture():
    assert A.view_bitness(bn.BinaryView(b"", arch=None, address_size=8)) == 64
    assert A.view_bitness(SimpleNamespace(arch=None, address_size=None)) is None
    assert A.view_bitness(SimpleNamespace()) is None


def test_function_bitness_is_none_outside_x86():
    view = bn.BinaryView(b"\x00" * 0x10, arch="aarch64", address_size=8)
    assert A.function_bitness(SimpleNamespace(arch=view.arch)) is None
    assert A.function_bitness(SimpleNamespace(arch=bn.Architecture("x86_64"))) == 64


def test_image_kind_of_user_and_kernel_images():
    user = synth.build_pe(64, imports=[("ntdll.dll", ["NtClose"])])
    kernel = synth.build_pe(64, imports=[("ntoskrnl.exe", ["IoCreateDevice"])], subsystem=1)
    assert A.image_kind(bn.BinaryView(user.image, start=0x400000, view_type="Mapped")) == "user"
    assert A.image_kind(bn.BinaryView(kernel.image, start=0x400000, view_type="Mapped")) == "kernel"
    raw = bn.BinaryView(kernel.file, start=0, view_type="Raw")
    assert A.image_kind(bn.BinaryView(b"\x00" * 0x10, start=0x140000000, view_type="PE", parent_view=raw)) \
        == "kernel"


def test_image_kind_of_other_views():
    assert A.image_kind(bn.BinaryView(b"\x7fELF" + bytes(12), view_type="ELF")) == "no_teb"
    assert A.image_kind(bn.BinaryView(b"\xcf\xfa\xed\xfe" + bytes(12), view_type="Mach-O")) == "no_teb"
    assert A.image_kind(bn.BinaryView(b"\x90" * 0x40, view_type="Raw")) == "user"  # no PE: assume user mode
    assert A.image_kind(bn.BinaryView(b"MZ" + bytes(0x3E), view_type="Raw")) == "user"  # MZ without PE headers
