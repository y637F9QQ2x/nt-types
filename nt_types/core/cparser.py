"""Parser and printer for the small C dialect of the bundled headers and prototypes.

Supported declarations (everything else is rejected with :class:`ParseError`):

* ``struct NAME;`` / ``union NAME;`` forward declarations,
* ``enum NAME : BASE { A = 1, B, C = -1 };`` enumerations with an explicit
  fixed-width integer base type (a member without a value continues from the
  previous one, as in C),
* ``struct NAME { ... };`` / ``union NAME { ... };`` definitions whose members
  may be anonymous or named inline ``struct``/``union`` bodies, bitfields,
  arrays and pointers,
* ``typedef TYPE NAME;`` and function-pointer typedefs
  ``typedef RET ([__stdcall|__cdecl|__fastcall]* NAME)(PARAMS);``,
* function prototypes ``RET [__stdcall|__cdecl|__fastcall] NAME(PARAMS);``.

Pointers may carry the Binary Ninja annotations ``__ptr32``/``__ptr64``
(explicit pointer width) and ``__offset(TYPE, N)`` (the pointer addresses
``N`` bytes into a ``TYPE``); members may be marked ``__padding``.

:func:`render_declarations` prints declarations back.  ``parse(render(d))``
reproduces ``d`` exactly; three output styles exist so that callers can fall
back to less Binary Ninja-specific syntax with the same memory layout.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, FrozenSet, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple, Union

from .ctokenizer import EOF, IDENT, NUMBER, PUNCT, Token, tokenize
from .errors import ParseError

__all__ = [
    "Aggregate",
    "BUILTIN_TYPES",
    "CONVENTIONS",
    "Decl",
    "Dependencies",
    "ENUM_BASES",
    "Enum",
    "Field",
    "ForwardDecl",
    "FunctionDecl",
    "MAX_ARRAY_DIMS",
    "MAX_ARRAY_LENGTH",
    "MAX_BITFIELD_WIDTH",
    "MAX_DECLS",
    "MAX_ENUM_MEMBERS",
    "MAX_FIELDS",
    "MAX_NESTING",
    "MAX_PARAMS",
    "MAX_POINTER_DEPTH",
    "Param",
    "Pointer",
    "STYLES",
    "TypeRef",
    "Typedef",
    "declared_names",
    "dependencies",
    "parse_declarations",
    "parse_prototype",
    "render_declaration",
    "render_declarations",
    "render_function",
    "render_function_pointer",
    "render_type",
]

#: Hard caps of the parser.
MAX_DECLS = 8192
MAX_FIELDS = 4096
MAX_NESTING = 16
MAX_POINTER_DEPTH = 8
MAX_ARRAY_DIMS = 4
MAX_ARRAY_LENGTH = 1 << 24
MAX_BITFIELD_WIDTH = 64
MAX_PARAMS = 64
MAX_ENUM_MEMBERS = 4096
MAX_OFFSET = 1 << 31

#: Type names the dialect knows without a declaration.  ``size_t`` is pointer-sized.
BUILTIN_TYPES: FrozenSet[str] = frozenset({
    "void", "char", "bool", "wchar16", "float", "double", "size_t",
    "int8_t", "uint8_t", "int16_t", "uint16_t", "int32_t", "uint32_t", "int64_t", "uint64_t",
})
CONVENTIONS: FrozenSet[str] = frozenset({"__stdcall", "__cdecl", "__fastcall"})
#: Underlying types an enumeration may have: name -> (signed, bits).
ENUM_BASES: Mapping[str, Tuple[bool, int]] = MappingProxyType({
    "int8_t": (True, 8), "uint8_t": (False, 8), "int16_t": (True, 16), "uint16_t": (False, 16),
    "int32_t": (True, 32), "uint32_t": (False, 32), "int64_t": (True, 64), "uint64_t": (False, 64),
})
QUALIFIERS: FrozenSet[str] = frozenset({"const", "volatile"})
_KEYWORDS: FrozenSet[str] = frozenset({
    "struct", "union", "enum", "typedef", "__ptr32", "__ptr64", "__offset", "__padding",
}) | CONVENTIONS | QUALIFIERS
#: C/C++ keywords and compiler extensions outside the dialect: reported by name instead of
#: producing a confusing syntax error further on.
_UNSUPPORTED: FrozenSet[str] = frozenset({
    "int", "long", "short", "signed", "unsigned", "static", "extern", "inline", "register",
    "auto", "restrict", "_Bool", "sizeof", "return", "if", "else", "for", "while", "do", "switch",
    "case", "default", "break", "continue", "goto", "class", "namespace", "template", "typename",
    "operator", "virtual", "public", "private", "protected", "friend", "using", "new", "delete",
    "this", "__int8", "__int16", "__int32", "__int64", "__packed", "__attribute__", "__declspec",
    "__based", "__convention", "__noreturn", "__pure", "__ptr_width", "__ptr8", "__ptr16",
    "__unaligned", "__restrict", "__thiscall", "__vectorcall", "__syscall", "__location",
})
#: Output styles of the printer:
#:  ``bn``       every annotation (the bundled headers' own syntax),
#:  ``compat``   no ``__offset``/``__padding``: offset pointers become pointers to the
#:               aggregate that declares them, padding becomes ordinary members,
#:  ``portable`` ``compat`` plus no ``__ptr32``/``__ptr64``: pointers of the target
#:               bitness become plain pointers, other widths become unsigned integers,
#:               enumerations become typedefs of their base type (same size, no names).
STYLES: Tuple[str, ...] = ("bn", "compat", "portable")


@dataclass(frozen=True)
class Pointer:
    """One ``*`` level with the annotations written after it."""

    width: Optional[int] = None
    offset_type: Optional[str] = None
    offset_value: int = 0
    qualifiers: Tuple[str, ...] = ()


@dataclass(frozen=True)
class TypeRef:
    """A type as written: base name, optional ``struct``/``union`` tag, pointer levels, array dimensions."""

    name: str
    tag: Optional[str] = None
    qualifiers: Tuple[str, ...] = ()
    pointers: Tuple[Pointer, ...] = ()
    dims: Tuple[int, ...] = ()

    @property
    def is_pointer(self) -> bool:
        return bool(self.pointers)


@dataclass(frozen=True)
class Field:
    """A member: ``type`` for ordinary members, ``inline`` for inline struct/union bodies."""

    name: Optional[str]
    type: Optional[TypeRef] = None
    inline: Optional["Aggregate"] = None
    bits: Optional[int] = None
    padding: bool = False


@dataclass(frozen=True)
class Aggregate:
    kind: str
    name: Optional[str]
    fields: Tuple[Field, ...]


@dataclass(frozen=True)
class ForwardDecl:
    kind: str
    name: str


@dataclass(frozen=True)
class Typedef:
    """``typedef TYPE NAME;`` or, with ``function``, a function-pointer typedef (``type`` is then ``void*``)."""

    name: str
    type: TypeRef
    function: Optional["FunctionDecl"] = None


@dataclass(frozen=True)
class Enum:
    """``enum NAME : BASE { ... };`` with the value of every member resolved."""

    name: str
    base: str
    members: Tuple[Tuple[str, int], ...]

    @property
    def kind(self) -> str:
        return "enum"

    def value(self, member: str) -> Optional[int]:
        return next((v for n, v in self.members if n == member), None)


@dataclass(frozen=True)
class Param:
    type: TypeRef
    name: Optional[str] = None


@dataclass(frozen=True)
class FunctionDecl:
    name: str
    returns: TypeRef
    params: Tuple[Param, ...] = ()
    variadic: bool = False
    convention: Optional[str] = None


Decl = Union[Aggregate, ForwardDecl, Typedef, FunctionDecl, Enum]
#: The ``type`` of a function-pointer typedef: what its layout is (a pointer).
_FUNCTION_POINTER = TypeRef("void", None, (), (Pointer(),))


# --------------------------------------------------------------------------- parser


class _Parser:
    def __init__(self, tokens: Sequence[Token]) -> None:
        self.tokens = tokens
        self.pos = 0

    # -- token helpers
    def peek(self, ahead: int = 0) -> Token:
        index = min(self.pos + ahead, len(self.tokens) - 1)
        return self.tokens[index]

    def next(self) -> Token:
        token = self.peek()
        if token.kind != EOF:
            self.pos += 1
        return token

    def at(self, text: str, ahead: int = 0) -> bool:
        token = self.peek(ahead)
        return token.kind in (IDENT, PUNCT) and token.text == text

    def accept(self, text: str) -> bool:
        if self.at(text):
            self.pos += 1
            return True
        return False

    def fail(self, message: str, token: Optional[Token] = None) -> ParseError:
        token = token or self.peek()
        found = "end of input" if token.kind == EOF else repr(token.text)
        return ParseError(f"{message} at {token.where()} (found {found})")

    def expect(self, text: str) -> Token:
        if not self.at(text):
            raise self.fail(f"expected {text!r}")
        return self.next()

    def identifier(self, what: str) -> str:
        token = self.peek()
        if token.kind != IDENT:
            raise self.fail(f"expected {what}")
        if token.text in _UNSUPPORTED:
            raise self.fail(f"unsupported keyword {token.text!r}")
        if token.text in _KEYWORDS:
            raise self.fail(f"expected {what}, not the keyword {token.text!r}")
        self.pos += 1
        return token.text

    def number(self, what: str, low: int, high: int) -> int:
        token = self.peek()
        if token.kind != NUMBER or token.value is None:
            raise self.fail(f"expected {what}")
        if not low <= token.value <= high:
            raise self.fail(f"{what} must be between {low} and {high}")
        self.pos += 1
        return token.value

    # -- grammar
    def declarations(self) -> List[Decl]:
        decls: List[Decl] = []
        while self.peek().kind != EOF:
            if len(decls) >= MAX_DECLS:
                raise self.fail(f"more than {MAX_DECLS} declarations")
            decls.append(self.top_level())
        return decls

    def top_level(self) -> Decl:
        if self.accept("typedef"):
            base = self.type_spec()
            pointers = self.pointers()
            if self.accept("("):
                convention = self.convention()
                self.expect("*")
                name = self.identifier("a typedef name")
                self.expect(")")
                params, variadic = self.parameters()
                self.expect(";")
                returns = TypeRef(base.name, base.tag, base.qualifiers, pointers)
                return Typedef(name, _FUNCTION_POINTER, FunctionDecl(name, returns, params, variadic, convention))
            name = self.identifier("a typedef name")
            dims = self.dims()
            self.expect(";")
            return Typedef(name, TypeRef(base.name, base.tag, base.qualifiers, pointers, dims))
        if self.accept("enum"):
            return self.enumeration()
        token = self.peek()
        if token.kind == IDENT and token.text in ("struct", "union"):
            if self.at(";", 2) and self.peek(1).kind == IDENT:
                kind = self.next().text
                name = self.identifier(f"a {kind} name")
                self.expect(";")
                return ForwardDecl(kind, name)
            if self.at("{", 1) or (self.peek(1).kind == IDENT and self.at("{", 2)):
                kind = self.next().text
                if self.at("{"):
                    raise self.fail(f"a top-level {kind} needs a name")
                name = self.identifier(f"a {kind} name")
                fields = self.body(0)
                self.expect(";")
                return Aggregate(kind, name, tuple(fields))
        return self.function()

    def type_spec(self) -> TypeRef:
        qualifiers: List[str] = []
        while self.peek().kind == IDENT and self.peek().text in QUALIFIERS:
            qualifiers.append(self.next().text)
        tag: Optional[str] = None
        if self.at("struct") or self.at("union") or self.at("enum"):
            tag = self.next().text
            name = self.identifier(f"a {tag} name")
        else:
            name = self.identifier("a type name")
        while self.peek().kind == IDENT and self.peek().text in QUALIFIERS:
            qualifiers.append(self.next().text)
        return TypeRef(name, tag, _qualifiers(qualifiers, self))

    def pointers(self) -> Tuple[Pointer, ...]:
        levels: List[Pointer] = []
        while self.at("*"):
            star = self.next()
            if len(levels) >= MAX_POINTER_DEPTH:
                raise self.fail(f"more than {MAX_POINTER_DEPTH} pointer levels", star)
            width: Optional[int] = None
            offset_type: Optional[str] = None
            offset_value = 0
            qualifiers: List[str] = []
            while True:
                token = self.peek()
                if token.kind != IDENT:
                    break
                if token.text in ("__ptr32", "__ptr64"):
                    if width is not None:
                        raise self.fail("a pointer can have only one width annotation")
                    self.next()
                    width = 4 if token.text == "__ptr32" else 8
                elif token.text == "__offset":
                    if offset_type is not None:
                        raise self.fail("a pointer can have only one __offset annotation")
                    if levels:
                        raise self.fail("__offset is only allowed on the first pointer level")
                    self.next()
                    self.expect("(")
                    offset_type = self.identifier("the __offset type name")
                    self.expect(",")
                    offset_value = self.number("the __offset value", 0, MAX_OFFSET)
                    self.expect(")")
                elif token.text in QUALIFIERS:
                    qualifiers.append(self.next().text)
                else:
                    break
            levels.append(Pointer(width, offset_type, offset_value, _qualifiers(qualifiers, self)))
        return tuple(levels)

    def dims(self) -> Tuple[int, ...]:
        dims: List[int] = []
        while self.accept("["):
            if len(dims) >= MAX_ARRAY_DIMS:
                raise self.fail(f"more than {MAX_ARRAY_DIMS} array dimensions")
            dims.append(self.number("an array length", 1, MAX_ARRAY_LENGTH))
            self.expect("]")
        return tuple(dims)

    def body(self, depth: int) -> List[Field]:
        if depth >= MAX_NESTING:
            raise self.fail(f"aggregates nested deeper than {MAX_NESTING} levels")
        self.expect("{")
        fields: List[Field] = []
        while not self.accept("}"):
            if self.peek().kind == EOF:
                raise self.fail("expected '}'")
            if len(fields) >= MAX_FIELDS:
                raise self.fail(f"more than {MAX_FIELDS} members")
            padding = self.accept("__padding")
            if (self.at("struct") or self.at("union")) and self.at("{", 1):
                if padding:
                    raise self.fail("__padding cannot mark an inline struct or union")
                kind = self.next().text
                inner = self.body(depth + 1)
                name = None if self.at(";") else self.identifier("a member name")
                self.expect(";")
                fields.append(Field(name, inline=Aggregate(kind, None, tuple(inner))))
                continue
            if (self.at("struct") or self.at("union")) and self.at("{", 2):
                raise self.fail("tagged definitions inside a struct or union are not supported")
            base = self.type_spec()
            while True:
                if len(fields) >= MAX_FIELDS:
                    raise self.fail(f"more than {MAX_FIELDS} members")
                pointers = self.pointers()
                name = self.identifier("a member name")
                dims = self.dims()
                bits: Optional[int] = None
                if self.accept(":"):
                    if pointers or dims:
                        raise self.fail("only integer members can be bitfields")
                    bits = self.number("a bitfield width", 1, MAX_BITFIELD_WIDTH)
                fields.append(Field(name, TypeRef(base.name, base.tag, base.qualifiers, pointers, dims),
                                    bits=bits, padding=padding))
                if not self.accept(","):
                    break
            self.expect(";")
        if not fields:
            raise self.fail("empty struct or union")
        _check_member_names(fields, self)
        return fields

    def enumeration(self) -> Enum:
        name = self.identifier("an enum name")
        self.expect(":")
        base_token = self.peek()
        base = self.identifier("the enum base type")
        if base not in ENUM_BASES:
            raise self.fail(f"the base type of an enum must be one of {', '.join(sorted(ENUM_BASES))}", base_token)
        signed, bits = ENUM_BASES[base]
        low, high = (-(1 << (bits - 1)), (1 << (bits - 1)) - 1) if signed else (0, (1 << bits) - 1)
        self.expect("{")
        members: List[Tuple[str, int]] = []
        seen: Set[str] = set()
        value = 0
        while not self.accept("}"):
            if len(members) >= MAX_ENUM_MEMBERS:
                raise self.fail(f"more than {MAX_ENUM_MEMBERS} enum members")
            token = self.peek()
            member = self.identifier("an enum member name")
            if member in seen:
                raise self.fail(f"duplicate enum member {member!r}", token)
            if self.accept("="):
                negative = self.accept("-")
                value = self.number("an enum value", 0, 1 << 64)
                value = -value if negative else value
            if not low <= value <= high:
                raise self.fail(f"enum value {value} of {member!r} does not fit in {base}", token)
            seen.add(member)
            members.append((member, value))
            value += 1
            if not self.accept(","):
                self.expect("}")
                break
        if not members:
            raise self.fail("empty enum")
        self.expect(";")
        return Enum(name, base, tuple(members))

    def convention(self) -> Optional[str]:
        if self.peek().kind == IDENT and self.peek().text in CONVENTIONS:
            return self.next().text
        return None

    def function(self) -> FunctionDecl:
        base = self.type_spec()
        pointers = self.pointers()
        convention = self.convention()
        name = self.identifier("a function name")
        params, variadic = self.parameters()
        self.expect(";")
        return FunctionDecl(name, TypeRef(base.name, base.tag, base.qualifiers, pointers), params, variadic,
                            convention)

    def parameters(self) -> Tuple[Tuple[Param, ...], bool]:
        """The parenthesized parameter list of a function or function-pointer declaration."""
        self.expect("(")
        params: List[Param] = []
        variadic = False
        if (self.at("void") or self.at("VOID")) and self.at(")", 1):
            self.next()
        while not self.accept(")"):
            if self.accept("..."):
                if not params:
                    raise self.fail("'...' needs a named parameter before it")
                variadic = True
                self.expect(")")
                break
            if len(params) >= MAX_PARAMS:
                raise self.fail(f"more than {MAX_PARAMS} parameters")
            ptype = self.type_spec()
            ppointers = self.pointers()
            pname: Optional[str] = None
            if self.peek().kind == IDENT and self.peek().text not in _KEYWORDS:
                pname = self.identifier("a parameter name")
            pdims = self.dims()
            params.append(Param(TypeRef(ptype.name, ptype.tag, ptype.qualifiers, ppointers, pdims), pname))
            if not self.accept(","):
                self.expect(")")
                break
        seen: Set[str] = set()
        for param in params:
            if param.name is not None:
                if param.name in seen:
                    raise self.fail(f"duplicate parameter name {param.name!r}")
                seen.add(param.name)
        return tuple(params), variadic


def _qualifiers(words: Iterable[str], parser: _Parser) -> Tuple[str, ...]:
    words = list(words)
    if len(set(words)) != len(words):
        raise parser.fail("duplicate type qualifier")
    return tuple(sorted(words))


def _member_names(fields: Iterable[Field]) -> Iterator[str]:
    """Names a struct/union body introduces, including those of anonymous inline members."""
    for field in fields:
        if field.name is not None:
            yield field.name
        elif field.inline is not None:
            yield from _member_names(field.inline.fields)


def _check_member_names(fields: Sequence[Field], parser: _Parser) -> None:
    seen: Set[str] = set()
    for name in _member_names(fields):
        if name in seen:
            raise parser.fail(f"duplicate member name {name!r}")
        seen.add(name)


def _validate(decls: Sequence[Decl]) -> None:
    """One namespace for struct/union tags, typedef names and function names (as in C++ and Binary Ninja)."""
    defined: Dict[str, str] = {}
    forward: Dict[str, str] = {}
    enumerators: Dict[str, str] = {}
    for decl in decls:
        if isinstance(decl, Enum):
            for member, _value in decl.members:  # C enumerators share one scope
                if member in enumerators:
                    raise ParseError(f"enum member {member!r} of {decl.name!r} is already a member of "
                                     f"{enumerators[member]!r}")
                enumerators[member] = decl.name
        if isinstance(decl, ForwardDecl):
            previous = forward.get(decl.name) or defined.get(decl.name)
            if previous is not None and previous != decl.kind:
                raise ParseError(f"{decl.name!r} is declared as both {previous} and {decl.kind}")
            forward[decl.name] = decl.kind
            continue
        if isinstance(decl, (Aggregate, Enum)):
            kind = decl.kind
        else:
            kind = "typedef" if isinstance(decl, Typedef) else "function"
        assert decl.name is not None  # top-level aggregates always have a name
        if decl.name in defined:
            raise ParseError(f"{decl.name!r} is defined more than once")
        if decl.name in forward and forward[decl.name] != kind:
            raise ParseError(f"{decl.name!r} is declared as both {forward[decl.name]} and {kind}")
        defined[decl.name] = kind


def parse_declarations(text: str) -> Tuple[Decl, ...]:
    """Parse a header; see the module docstring for the accepted dialect."""
    decls = _Parser(tokenize(text)).declarations()
    _validate(decls)
    return tuple(decls)


def parse_prototype(text: str) -> FunctionDecl:
    """Parse exactly one function prototype (the trailing ``;`` is optional)."""
    source = text if text.rstrip().endswith(";") else text + ";"
    decls = parse_declarations(source)
    if len(decls) != 1 or not isinstance(decls[0], FunctionDecl):
        raise ParseError("expected exactly one function prototype")
    return decls[0]


def declared_names(decls: Iterable[Decl]) -> Tuple[str, ...]:
    """Names defined (not just forward-declared) by ``decls``, in order."""
    return tuple(d.name for d in decls if not isinstance(d, ForwardDecl) and d.name is not None)


# --------------------------------------------------------------------------- dependencies


@dataclass(frozen=True)
class Dependencies:
    """Names a declaration needs: complete types (``by_value``) and names only behind pointers."""

    by_value: FrozenSet[str]
    by_pointer: FrozenSet[str]

    @property
    def all(self) -> FrozenSet[str]:
        return self.by_value | self.by_pointer


def _type_names(ref: TypeRef, by_value: Set[str], by_pointer: Set[str]) -> None:
    if ref.name not in BUILTIN_TYPES:
        (by_pointer if ref.pointers else by_value).add(ref.name)
    for level in ref.pointers:
        if level.offset_type is not None:
            by_pointer.add(level.offset_type)


def _field_names(fields: Iterable[Field], by_value: Set[str], by_pointer: Set[str]) -> None:
    for field in fields:
        if field.inline is not None:
            _field_names(field.inline.fields, by_value, by_pointer)
        elif field.type is not None:
            _type_names(field.type, by_value, by_pointer)


def dependencies(decl: Decl) -> Dependencies:
    by_value: Set[str] = set()
    by_pointer: Set[str] = set()
    if isinstance(decl, Aggregate):
        _field_names(decl.fields, by_value, by_pointer)
    elif isinstance(decl, Typedef) and decl.function is not None:
        # a function-pointer typedef needs only the names of its return and parameter types
        _type_names(decl.function.returns, by_pointer, by_pointer)
        for param in decl.function.params:
            _type_names(param.type, by_pointer, by_pointer)
    elif isinstance(decl, Typedef):
        _type_names(decl.type, by_value, by_pointer)
    elif isinstance(decl, FunctionDecl):
        _type_names(decl.returns, by_value, by_pointer)
        for param in decl.params:
            _type_names(param.type, by_value, by_pointer)
    own = {decl.name}
    return Dependencies(frozenset(by_value - own), frozenset(by_pointer - by_value - own))


# --------------------------------------------------------------------------- printer


def _check_style(style: str, bitness: Optional[int]) -> None:
    if style not in STYLES:
        raise ValueError(f"unknown style {style!r}; expected one of {', '.join(STYLES)}")
    if style == "portable" and bitness not in (32, 64):
        raise ValueError("the portable style needs bitness 32 or 64")


def render_type(ref: TypeRef, name: Optional[str] = None, *, style: str = "bn", bitness: Optional[int] = None,
                enclosing: Optional[Tuple[str, str]] = None) -> str:
    """C text of ``ref`` (followed by ``name`` when given).

    ``enclosing`` is ``(kind, name)`` of the aggregate that declares the member; the
    ``compat`` and ``portable`` styles use it to replace an offset pointer by a pointer to
    that aggregate (in an intrusive list the link points at the next node's links).
    """
    _check_style(style, bitness)
    base_name, base_tag, base_qualifiers = ref.name, ref.tag, ref.qualifiers
    pointers = list(ref.pointers)
    if style != "bn" and pointers and pointers[0].offset_type is not None:
        first = pointers[0]
        pointers[0] = Pointer(first.width, None, 0, first.qualifiers)
        if enclosing is not None:
            base_tag, base_name = enclosing
            base_qualifiers = ()
    if style == "portable" and pointers:
        width = pointers[-1].width
        if width is not None and width * 8 != bitness:
            text = f"uint{width * 8}_t"
            if name:
                text += f" {name}"
            return text + "".join(f"[{d}]" for d in ref.dims)
    if style == "portable" and base_tag == "enum":
        base_tag = None  # the portable style renders enumerations as typedefs of the same name
    text = " ".join(base_qualifiers + ((base_tag,) if base_tag else ()) + (base_name,))
    for level in pointers:
        text += "*"
        words = list(level.qualifiers)
        if level.width is not None and style != "portable":
            words.append("__ptr32" if level.width == 4 else "__ptr64")
        if level.offset_type is not None:
            words.append(f"__offset({level.offset_type}, {level.offset_value:#x})")
        if words:
            text += " " + " ".join(words)
    if name:
        text += f" {name}"
    return text + "".join(f"[{d}]" for d in ref.dims)


def _render_fields(fields: Sequence[Field], indent: int, style: str, bitness: Optional[int],
                   enclosing: Optional[Tuple[str, str]]) -> List[str]:
    pad = "    " * indent
    lines: List[str] = []
    for field in fields:
        if field.inline is not None:
            lines.append(f"{pad}{field.inline.kind}")
            lines.append(f"{pad}{{")
            lines.extend(_render_fields(field.inline.fields, indent + 1, style, bitness, None))
            lines.append(f"{pad}}}{' ' + field.name if field.name else ''};")
            continue
        assert field.type is not None
        text = render_type(field.type, field.name, style=style, bitness=bitness, enclosing=enclosing)
        if field.bits is not None:
            text += f" : {field.bits}"
        prefix = "__padding " if field.padding and style == "bn" else ""
        lines.append(f"{pad}{prefix}{text};")
    return lines


def _parameter_list(decl: FunctionDecl, style: str, bitness: Optional[int]) -> str:
    params = [render_type(p.type, p.name, style=style, bitness=bitness) for p in decl.params]
    if decl.variadic:
        params.append("...")
    return ", ".join(params) if params else "void"


def _calling_convention(decl: FunctionDecl, convention: Optional[str]) -> Optional[str]:
    if convention is not None and convention not in CONVENTIONS:
        raise ValueError(f"unknown calling convention {convention!r}")
    return convention if convention is not None else decl.convention


def render_function(decl: FunctionDecl, *, style: str = "bn", bitness: Optional[int] = None,
                    convention: Optional[str] = None) -> str:
    """Prototype text without the trailing ``;``; ``convention`` overrides the declared one."""
    conv = _calling_convention(decl, convention)
    head = render_type(decl.returns, style=style, bitness=bitness)
    if conv:
        head += f" {conv}"
    return f"{head} {decl.name}({_parameter_list(decl, style, bitness)})"


def render_function_pointer(decl: FunctionDecl, *, style: str = "bn", bitness: Optional[int] = None,
                            convention: Optional[str] = None) -> str:
    """``RET (CONV* NAME)(PARAMS)``: a function-pointer declarator without ``typedef`` and ``;``."""
    conv = _calling_convention(decl, convention)
    head = render_type(decl.returns, style=style, bitness=bitness)
    return f"{head} ({conv or ''}* {decl.name})({_parameter_list(decl, style, bitness)})"


def _render_enum(decl: Enum, style: str) -> str:
    if style == "portable":
        return f"typedef {decl.base} {decl.name};"
    lines = [f"enum {decl.name} : {decl.base}", "{"]
    last = len(decl.members) - 1
    for index, (member, value) in enumerate(decl.members):
        text = f"{value:#x}" if value >= 0 else f"-{-value:#x}"
        lines.append(f"    {member} = {text}{',' if index < last else ''}")
    lines.append("};")
    return "\n".join(lines)


def render_declaration(decl: Decl, *, style: str = "bn", bitness: Optional[int] = None) -> str:
    _check_style(style, bitness)
    if isinstance(decl, ForwardDecl):
        return f"{decl.kind} {decl.name};"
    if isinstance(decl, Enum):
        return _render_enum(decl, style)
    if isinstance(decl, Typedef) and decl.function is not None:
        return f"typedef {render_function_pointer(decl.function, style=style, bitness=bitness)};"
    if isinstance(decl, Typedef):
        return f"typedef {render_type(decl.type, decl.name, style=style, bitness=bitness)};"
    if isinstance(decl, FunctionDecl):
        return render_function(decl, style=style, bitness=bitness) + ";"
    assert decl.name is not None
    lines = [f"{decl.kind} {decl.name}", "{"]
    lines.extend(_render_fields(decl.fields, 1, style, bitness, (decl.kind, decl.name)))
    lines.append("};")
    return "\n".join(lines)


def render_declarations(decls: Iterable[Decl], *, style: str = "bn", bitness: Optional[int] = None) -> str:
    """Declarations separated by blank lines, ending with a newline."""
    return "\n\n".join(render_declaration(d, style=style, bitness=bitness) for d in decls) + "\n"
