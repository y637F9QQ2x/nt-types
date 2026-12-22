"""Memory layout of parsed C declarations, following the Microsoft x86/x64 rules.

Scalars and pointers are aligned to their size (capped by ``max_align``,
8 by default as with MSVC's ``/Zp8``); a struct is aligned to its most aligned
member and padded to a multiple of that.  Bitfields use the MSVC rule: a
bitfield continues the current storage unit when it has the same declared
type size and still fits, otherwise it starts a new, aligned unit.

``max_align=4`` reproduces the i386 System V rule (8-byte scalars aligned to
4); the bundled headers spell out every padding byte so that both rules give
the same layout, which the tests check.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple

from .cparser import (Aggregate, BUILTIN_TYPES, Decl, ENUM_BASES, Enum, Field, ForwardDecl, FunctionDecl, TypeRef,
                      Typedef, parse_declarations, render_type)
from .errors import ParseError

__all__ = [
    "Layout",
    "MAX_TYPE_SIZE",
    "Member",
    "Resolved",
    "SCALAR_SIZES",
    "TypeTable",
    "parse_path",
]

SCALAR_SIZES: Mapping[str, int] = MappingProxyType({
    "char": 1, "bool": 1, "int8_t": 1, "uint8_t": 1,
    "wchar16": 2, "int16_t": 2, "uint16_t": 2,
    "int32_t": 4, "uint32_t": 4, "float": 4,
    "int64_t": 8, "uint64_t": 8, "double": 8,
})
_NOT_INTEGER = frozenset({"float", "double"})
MAX_TYPE_SIZE = 1 << 31
MAX_DEPTH = 64
MAX_PATH_PARTS = 32
_PATH_PART = re.compile(r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)(?P<index>(?:\[(?:0[xX][0-9A-Fa-f]+|[0-9]+)\])*)")
_INDEX = re.compile(r"\[(0[xX][0-9A-Fa-f]+|[0-9]+)\]")


@dataclass(frozen=True)
class Member:
    """A member at its byte offset in the containing type (members of anonymous inline bodies included)."""

    name: str
    offset: int
    size: int
    align: int
    type_text: str
    dims: Tuple[int, ...] = ()
    element_size: int = 0
    bit_offset: Optional[int] = None
    bit_width: Optional[int] = None
    padding: bool = False
    aggregate: Optional[str] = None
    inline: Optional["Layout"] = None

    @property
    def is_bitfield(self) -> bool:
        return self.bit_width is not None


@dataclass(frozen=True)
class Layout:
    name: Optional[str]
    kind: str
    size: int
    align: int
    members: Tuple[Member, ...]
    holes: Tuple[Tuple[int, int], ...]

    def member(self, name: str) -> Optional[Member]:
        for member in self.members:
            if member.name == name:
                return member
        return None

    @property
    def visible_members(self) -> Tuple[Member, ...]:
        return tuple(m for m in self.members if not m.padding)


@dataclass(frozen=True)
class Resolved:
    """Result of :meth:`TypeTable.resolve`: absolute offset and size of a member path."""

    path: str
    offset: int
    size: int
    member: Member


@dataclass(frozen=True)
class _Info:
    size: int
    align: int
    integer: bool
    dims: Tuple[int, ...]
    element_size: int
    aggregate: Optional[str]


def _align_up(value: int, align: int) -> int:
    return (value + align - 1) // align * align


def parse_path(path: str) -> List[Tuple[str, Tuple[int, ...]]]:
    """``"CurrentDirectores[2].DosPath.Length"`` -> ``[("CurrentDirectores", (2,)), ("DosPath", ()), ...]``."""
    if not isinstance(path, str) or not path:
        raise ParseError("a member path must be a non-empty string")
    parts = path.split(".")
    if len(parts) > MAX_PATH_PARTS:
        raise ParseError(f"member path {path!r} has more than {MAX_PATH_PARTS} parts")
    result = []
    for part in parts:
        match = _PATH_PART.fullmatch(part)
        if match is None:
            raise ParseError(f"invalid member path {path!r}")
        # decimal unless 0x-prefixed: int(i, 0) would reject a decimal with leading zeros ("[01]")
        indexes = tuple(int(i, 16) if i[:2].lower() == "0x" else int(i, 10)
                        for i in _INDEX.findall(match.group("index")))
        result.append((match.group("name"), indexes))
    return result


class TypeTable:
    """Struct, union and typedef declarations with layout queries for a given bitness."""

    def __init__(self, decls: Iterable[Decl]) -> None:
        self._aggregates: Dict[str, Aggregate] = {}
        self._typedefs: Dict[str, TypeRef] = {}
        self._forward: Dict[str, str] = {}
        self._functions: Dict[str, FunctionDecl] = {}
        self._enums: Dict[str, Enum] = {}
        self._function_pointers: Dict[str, FunctionDecl] = {}
        self._order: List[str] = []
        for decl in decls:
            if isinstance(decl, ForwardDecl):
                self._forward.setdefault(decl.name, decl.kind)
                continue
            assert decl.name is not None
            if (decl.name in self._aggregates or decl.name in self._typedefs or decl.name in self._functions
                    or decl.name in self._enums):
                raise ParseError(f"{decl.name!r} is defined more than once")
            if isinstance(decl, Aggregate):
                self._aggregates[decl.name] = decl
            elif isinstance(decl, Enum):
                self._enums[decl.name] = decl
            elif isinstance(decl, Typedef):
                self._typedefs[decl.name] = decl.type
                if decl.function is not None:
                    self._function_pointers[decl.name] = decl.function
            else:
                self._functions[decl.name] = decl
            self._order.append(decl.name)
        self._cache: Dict[Tuple[str, int, int], Layout] = {}
        self._check_references()

    @classmethod
    def from_text(cls, text: str) -> "TypeTable":
        return cls(parse_declarations(text))

    # -- introspection
    @property
    def names(self) -> Tuple[str, ...]:
        """Defined struct, union, typedef and function names in declaration order."""
        return tuple(self._order)

    @property
    def aggregate_names(self) -> Tuple[str, ...]:
        return tuple(n for n in self._order if n in self._aggregates)

    def aggregate(self, name: str) -> Optional[Aggregate]:
        return self._aggregates.get(name)

    def typedef(self, name: str) -> Optional[TypeRef]:
        return self._typedefs.get(name)

    def function(self, name: str) -> Optional[FunctionDecl]:
        return self._functions.get(name)

    def enum(self, name: str) -> Optional[Enum]:
        return self._enums.get(name)

    @property
    def enum_names(self) -> Tuple[str, ...]:
        return tuple(n for n in self._order if n in self._enums)

    def function_pointer(self, name: str) -> Optional[FunctionDecl]:
        """The signature of a function-pointer typedef, ``None`` for other names."""
        return self._function_pointers.get(name)

    def knows(self, name: str) -> bool:
        return (name in BUILTIN_TYPES or name in self._aggregates or name in self._typedefs
                or name in self._forward or name in self._enums)

    def _check_references(self) -> None:
        def check(ref: TypeRef, owner: str) -> None:
            if not self.knows(ref.name):
                raise ParseError(f"{owner}: unknown type name {ref.name!r}")
            if ref.tag is not None and ref.name in self._typedefs:
                raise ParseError(f"{owner}: {ref.name!r} is a typedef, not a {ref.tag}")
            if ref.tag == "enum" and ref.name not in self._enums:
                raise ParseError(f"{owner}: {ref.name!r} is not an enum")
            kind = self._aggregates[ref.name].kind if ref.name in self._aggregates else self._forward.get(ref.name)
            if ref.tag is not None and kind is not None and kind != ref.tag:
                raise ParseError(f"{owner}: {ref.name!r} is a {kind}, not a {ref.tag}")
            for level in ref.pointers:
                if level.offset_type is not None and level.offset_type not in self._aggregates \
                        and level.offset_type not in self._forward:
                    raise ParseError(f"{owner}: __offset names unknown aggregate {level.offset_type!r}")

        def fields(items: Sequence[Field], owner: str) -> None:
            for item in items:
                if item.inline is not None:
                    fields(item.inline.fields, owner)
                elif item.type is not None:
                    check(item.type, owner)

        for name, agg in self._aggregates.items():
            fields(agg.fields, name)
        for name, ref in self._typedefs.items():
            check(ref, name)
        for name, func in list(self._functions.items()) + list(self._function_pointers.items()):
            check(func.returns, name)
            for param in func.params:
                check(param.type, name)

    # -- type information
    def _info(self, ref: TypeRef, bitness: int, max_align: int, stack: Tuple[str, ...]) -> _Info:
        if len(stack) > MAX_DEPTH:
            raise ParseError(f"type nesting deeper than {MAX_DEPTH} levels: {' -> '.join(stack[-4:])}")
        if ref.pointers:
            width = ref.pointers[-1].width or bitness // 8
            base = _Info(width, min(width, max_align), False, (), width, None)
        elif ref.name in SCALAR_SIZES:
            size = SCALAR_SIZES[ref.name]
            base = _Info(size, min(size, max_align), ref.name not in _NOT_INTEGER, (), size, None)
        elif ref.name == "size_t":
            size = bitness // 8
            base = _Info(size, min(size, max_align), True, (), size, None)
        elif ref.name in self._enums:
            size = ENUM_BASES[self._enums[ref.name].base][1] // 8
            base = _Info(size, min(size, max_align), True, (), size, None)
        elif ref.name == "void":
            raise ParseError(f"{stack[-1] if stack else 'type'}: 'void' cannot be used by value")
        elif ref.name in self._typedefs:
            if ref.name in stack:
                raise ParseError(f"typedef cycle through {ref.name!r}")
            base = self._info(self._typedefs[ref.name], bitness, max_align, stack + (ref.name,))
        elif ref.name in self._aggregates:
            layout = self._layout(ref.name, bitness, max_align, stack)
            base = _Info(layout.size, layout.align, False, (), layout.size, ref.name)
        else:
            raise ParseError(f"{stack[-1] if stack else 'type'}: incomplete type {ref.name!r} used by value")
        if not ref.dims:
            return base
        count = 1
        for dim in ref.dims:
            count *= dim
        size = base.size * count
        if size > MAX_TYPE_SIZE:
            raise ParseError(f"array of {ref.name!r} is larger than {MAX_TYPE_SIZE:#x} bytes")
        return _Info(size, base.align, False, ref.dims + base.dims, base.element_size, base.aggregate)

    def sizeof(self, ref: TypeRef, bitness: int, *, max_align: int = 8) -> int:
        _check_bitness(bitness, max_align)
        return self._info(ref, bitness, max_align, ()).size

    # -- layouts
    def layout(self, name: str, bitness: int, *, max_align: int = 8) -> Layout:
        _check_bitness(bitness, max_align)
        if name not in self._aggregates:
            if name in self._typedefs:
                info = self._info(self._typedefs[name], bitness, max_align, (name,))
                if info.aggregate is not None and not info.dims:
                    return self._layout(info.aggregate, bitness, max_align, (name,))
            raise KeyError(f"no struct or union named {name!r}")
        return self._layout(name, bitness, max_align, ())

    def _layout(self, name: str, bitness: int, max_align: int, stack: Tuple[str, ...]) -> Layout:
        key = (name, bitness, max_align)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        if name in stack:
            raise ParseError(f"{name!r} contains itself by value ({' -> '.join(stack + (name,))})")
        agg = self._aggregates[name]
        layout = self._layout_body(agg.kind, name, agg.fields, bitness, max_align, stack + (name,))
        self._cache[key] = layout
        return layout

    def _layout_body(self, kind: str, name: Optional[str], fields: Sequence[Field], bitness: int,
                     max_align: int, stack: Tuple[str, ...]) -> Layout:
        union = kind == "union"
        members: List[Member] = []
        cursor = 0
        align = 1
        unit: Optional[List[int]] = None  # [offset, size, used_bits] of the open bitfield unit
        for field in fields:
            if field.inline is not None:
                unit = None
                sub = self._layout_body(field.inline.kind, None, field.inline.fields, bitness, max_align, stack)
                offset = 0 if union else _align_up(cursor, sub.align)
                if field.name is None:
                    members.extend(_shifted(m, offset) for m in sub.members)
                else:
                    members.append(Member(field.name, offset, sub.size, sub.align, f"{field.inline.kind} {{...}}",
                                          element_size=sub.size, inline=sub))
                cursor = max(cursor, sub.size) if union else offset + sub.size
                align = max(align, sub.align)
                continue
            assert field.type is not None and field.name is not None
            info = self._info(field.type, bitness, max_align, stack)
            text = render_type(field.type)
            if field.bits is not None:
                if not info.integer or info.dims:
                    raise ParseError(f"{stack[-1]}.{field.name}: a bitfield needs an integer type, not {text}")
                if field.bits > info.size * 8:
                    raise ParseError(f"{stack[-1]}.{field.name}: {field.bits} bits do not fit in {text}")
                if union:
                    offset, bit = 0, 0
                elif unit is not None and unit[1] == info.size and unit[2] + field.bits <= info.size * 8:
                    offset, bit = unit[0], unit[2]
                    unit[2] += field.bits
                else:
                    offset, bit = _align_up(cursor, info.align), 0
                    unit = [offset, info.size, field.bits]
                    cursor = offset + info.size
                members.append(Member(field.name, offset, info.size, info.align, text, (), info.size, bit,
                                      field.bits, field.padding, None))
                if union:
                    cursor = max(cursor, info.size)
                align = max(align, info.align)
                continue
            unit = None
            offset = 0 if union else _align_up(cursor, info.align)
            cursor = max(cursor, info.size) if union else offset + info.size
            align = max(align, info.align)
            members.append(Member(field.name, offset, info.size, info.align, text, info.dims, info.element_size,
                                  None, None, field.padding, info.aggregate))
        size = _align_up(cursor, align)
        if size > MAX_TYPE_SIZE:
            raise ParseError(f"{stack[-1] if stack else kind} is larger than {MAX_TYPE_SIZE:#x} bytes")
        return Layout(name, kind, size, align, tuple(members), _holes(members, size))

    # -- queries
    def resolve(self, name: str, path: str, bitness: int, *, max_align: int = 8) -> Optional[Resolved]:
        """Absolute offset and size of ``path`` in ``name`` (``None`` when a member does not exist).

        A path is a dotted member list with optional array indexes, e.g.
        ``"NtTib.Self"``, ``"TlsSlots[3]"`` or ``"CurrentDirectores[2].DosPath"``.
        """
        parts = parse_path(path)
        layout = self.layout(name, bitness, max_align=max_align)
        offset = 0
        for position, (part, indexes) in enumerate(parts):
            member = layout.member(part)
            if member is None:
                return None
            offset += member.offset
            size = member.size
            if indexes:
                if len(indexes) > len(member.dims):
                    return None
                stride = member.size
                for index, dim in zip(indexes, member.dims):
                    if not 0 <= index < dim:
                        return None
                    stride //= dim
                    offset += index * stride
                size = stride
            last = position == len(parts) - 1
            if last:
                return Resolved(path, offset, size, member)
            if member.inline is not None and not member.dims:
                layout = member.inline
            elif member.aggregate is not None and len(indexes) == len(member.dims):
                layout = self._layout(member.aggregate, bitness, max_align, ())
            else:
                return None
        return None  # pragma: no cover - the loop always returns

    def field_at(self, name: str, offset: int, bitness: int, *, max_align: int = 8) -> Optional[Tuple[str, int]]:
        """Deepest member path covering byte ``offset`` and the offset within it.

        Overlapping union members resolve to the first one declared; padding and
        holes return the enclosing path (``None`` at the top level).
        """
        layout = self.layout(name, bitness, max_align=max_align)
        if not 0 <= offset < layout.size:
            return None
        path: List[str] = []
        delta = offset
        for _ in range(MAX_DEPTH):
            hit = next((m for m in layout.members
                        if not m.padding and m.offset <= delta < m.offset + m.size), None)
            if hit is None:
                break
            delta -= hit.offset
            part = hit.name
            if hit.dims:
                index = delta // hit.element_size
                delta %= hit.element_size
                digits = []
                for dim in reversed(hit.dims):
                    digits.append(index % dim)
                    index //= dim
                part += "".join(f"[{d}]" for d in reversed(digits))
            path.append(part)
            if hit.inline is not None:
                layout = hit.inline
            elif hit.aggregate is not None:
                layout = self._layout(hit.aggregate, bitness, max_align, ())
            else:
                break
        if not path:
            return None
        return ".".join(path), delta

    def walk(self, name: str, bitness: int, *, max_align: int = 8) -> Iterator[Tuple[str, int, Member]]:
        """Every member as ``(path, absolute offset, member)``, entering nested structs and unions (not arrays)."""
        def visit(layout: Layout, prefix: str, base: int, depth: int) -> Iterator[Tuple[str, int, Member]]:
            if depth > MAX_DEPTH:
                raise ParseError(f"{name}: nesting deeper than {MAX_DEPTH} levels")
            for member in layout.members:
                path = f"{prefix}{member.name}"
                yield path, base + member.offset, member
                if member.dims:
                    continue
                if member.inline is not None:
                    yield from visit(member.inline, path + ".", base + member.offset, depth + 1)
                elif member.aggregate is not None:
                    inner = self._layout(member.aggregate, bitness, max_align, ())
                    yield from visit(inner, path + ".", base + member.offset, depth + 1)

        yield from visit(self.layout(name, bitness, max_align=max_align), "", 0, 0)


def _check_bitness(bitness: int, max_align: int) -> None:
    if bitness not in (32, 64):
        raise ValueError(f"bitness must be 32 or 64, not {bitness!r}")
    if max_align not in (1, 2, 4, 8, 16):
        raise ValueError(f"max_align must be a power of two up to 16, not {max_align!r}")


def _shifted(member: Member, delta: int) -> Member:
    return Member(member.name, member.offset + delta, member.size, member.align, member.type_text, member.dims,
                  member.element_size, member.bit_offset, member.bit_width, member.padding, member.aggregate,
                  member.inline)


def _holes(members: Sequence[Member], size: int) -> Tuple[Tuple[int, int], ...]:
    spans = sorted((m.offset, m.offset + m.size) for m in members)
    holes: List[Tuple[int, int]] = []
    cursor = 0
    for start, end in spans:
        if start > cursor:
            holes.append((cursor, start))
        cursor = max(cursor, end)
    if cursor < size:
        holes.append((cursor, size))
    return tuple(holes)
