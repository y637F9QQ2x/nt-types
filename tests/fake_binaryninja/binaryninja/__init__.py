"""Offline stand-in for the parts of the Binary Ninja Python API used by this plugin (tests only).

Signatures follow the real API (Binary Ninja 6.0's Python sources) so that
wrong argument lists fail here just as they would in the product.  Module-level lists record
what the plugin did; ``_reset_all()`` clears every piece of shared state
between tests.

The C parsers are deliberately simple: they find the names a source defines,
check that braces balance, reject the tokens listed in ``STATE["reject"]``
(to simulate a Binary Ninja that does not know an annotation) and, for
``parse_type_string``, refuse all-caps type names the view does not know.
"""

from __future__ import annotations

import enum
import json
import re
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

#: Marks this module as the test stand-in (tests/conftest.py asserts it).
FAKE = True

# --------------------------------------------------------------------------- enums
# Member names and values match the public API's binaryninja/enums.py (Vector 35's binaryninja-api, MIT), as an
# interface has to; tests/test_api_conformance.py compares them with a local installation.


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 16
    SegmentDenyWrite = 32
    SegmentDenyExecute = 64


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7


class TypeClass(enum.IntEnum):
    VoidTypeClass = 0
    BoolTypeClass = 1
    IntegerTypeClass = 2
    FloatTypeClass = 3
    StructureTypeClass = 4
    EnumerationTypeClass = 5
    PointerTypeClass = 6
    ArrayTypeClass = 7
    FunctionTypeClass = 8
    VarArgsTypeClass = 9
    ValueTypeClass = 10
    NamedTypeReferenceClass = 11
    WideCharTypeClass = 12


class RegisterValueType(enum.IntEnum):
    UndeterminedValue = 0
    EntryValue = 1
    ConstantValue = 2
    ConstantPointerValue = 3


class TypeParserErrorSeverity(enum.IntEnum):
    IgnoredSeverity = 0
    NoteSeverity = 1
    RemarkSeverity = 2
    WarningSeverity = 3
    ErrorSeverity = 4
    FatalSeverity = 5


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


# --------------------------------------------------------------------------- shared recorder state

LOG: List[tuple] = []  # (level, text, logger)
MESSAGES: List[tuple] = []  # (title, text, buttons, icon)
REPORTS: List[tuple] = []  # (view or None, title, contents, plaintext)
PROMPTS: List[tuple] = []  # (function name, args)
PARSES: List[tuple] = []  # (parser kind, source text)
RESPONSES: Dict[str, List[Any]] = {}
#: ``reject``: parser kind ("isolated", "view", "string") -> tokens that make it fail;
#: ``isolated``: whether TypeParser.default exists; ``ui``: core_ui_enabled().
STATE: Dict[str, Any] = {"ui": False, "reject": {}, "isolated": True}
PLATFORMS: Dict[str, "Platform"] = {}


def queue_response(function: str, value: Any) -> None:
    """Script the next answer of an interaction function (FIFO per function)."""
    RESPONSES.setdefault(function, []).append(value)


def _answer(function: str, args: tuple, default: Any = None) -> Any:
    PROMPTS.append((function, args))
    queue = RESPONSES.get(function)
    return queue.pop(0) if queue else default


def _reset_all() -> None:
    LOG.clear()
    MESSAGES.clear()
    REPORTS.clear()
    PROMPTS.clear()
    PARSES.clear()
    MAIN_THREAD.clear()
    RESPONSES.clear()
    PLATFORMS.clear()
    STATE.clear()
    STATE.update({"ui": False, "reject": {}, "isolated": True})
    PluginCommand.reset()
    Settings.reset()


# --------------------------------------------------------------------------- logging


def _logger(level: str) -> Callable[..., None]:
    def write(text: Any, logger: str = "") -> None:
        LOG.append((level, str(text), logger))
    write.__name__ = f"log_{level}"
    return write


log_debug = _logger("debug")
log_info = _logger("info")
log_warn = _logger("warn")
log_error = _logger("error")
log_alert = _logger("alert")


# --------------------------------------------------------------------------- plugin commands


class PluginCommand:
    registered: List[Dict[str, Any]] = []

    @classmethod
    def reset(cls) -> None:
        cls.registered = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable, is_valid: Optional[Callable]) -> None:
        if not isinstance(name, str) or not isinstance(description, str) or not callable(action):
            raise TypeError("PluginCommand registration needs (str, str, callable[, callable])")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable")
        cls.registered.append({"kind": kind, "name": name, "description": description, "action": action,
                               "is_valid": is_valid})

    @classmethod
    def register(cls, name: str, description: str, action: Callable, is_valid: Optional[Callable] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable,
                             is_valid: Optional[Callable] = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(cls, name: str, description: str, action: Callable,
                           is_valid: Optional[Callable] = None) -> None:
        cls._add("range", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Callable,
                              is_valid: Optional[Callable] = None) -> None:
        cls._add("function", name, description, action, is_valid)

    @classmethod
    def find(cls, name: str) -> Dict[str, Any]:
        matches = [c for c in cls.registered if c["name"] == name]
        if len(matches) != 1:
            raise KeyError(f"{len(matches)} commands named {name!r}")
        return matches[0]


# --------------------------------------------------------------------------- settings


class Settings:
    """Dict-backed settings; values are stored per (key, resource id)."""

    _groups: Dict[str, str] = {}
    _schema: Dict[str, Dict[str, Any]] = {}
    _values: Dict[tuple, Any] = {}

    def __init__(self, instance_id: Optional[str] = None, handle: Any = None) -> None:
        self.instance_id = instance_id or "default"

    @classmethod
    def reset(cls) -> None:
        cls._groups = {}
        cls._schema = {}
        cls._values = {}

    def register_group(self, group: str, title: str) -> bool:
        self._groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        props = json.loads(properties)
        group = key.split(".", 1)[0]
        if group not in self._groups or "." not in key:
            return False
        for required in ("title", "type", "description"):
            if required not in props:
                raise ValueError(f"setting {key} lacks {required!r}")
        if props["type"] not in ("array", "boolean", "number", "string", "object"):
            raise ValueError(f"setting {key} has an invalid type")
        if "enum" in props and props.get("default") not in props["enum"]:
            raise ValueError(f"setting {key}: the default is not one of the enum values")
        self._schema[key] = props
        return True

    def contains(self, key: str) -> bool:
        return key in self._schema

    def keys(self) -> List[str]:
        return sorted(self._schema)

    @staticmethod
    def _resource_id(resource: Any) -> Any:
        return None if resource is None else id(resource)

    def _get(self, key: str, resource: Any, expected: str) -> Any:
        props = self._schema[key]  # KeyError for unregistered keys, like an invalid lookup
        if props["type"] != expected:
            raise TypeError(f"{key} is a {props['type']} setting, not {expected}")
        for scope in (self._resource_id(resource), None):
            if (key, scope) in self._values:
                return self._values[(key, scope)]
        return props.get("default")

    def _set(self, key: str, value: Any, resource: Any, expected: str) -> bool:
        if self._schema.get(key, {}).get("type") != expected:
            raise TypeError(f"{key} is not a {expected} setting")
        self._values[(key, self._resource_id(resource))] = value
        return True

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, resource, "boolean"))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, resource, "string"))

    def set_bool(self, key: str, value: bool, resource: Any = None,
                 scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value), resource, "boolean")

    def set_string(self, key: str, value: str, resource: Any = None,
                   scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, str(value), resource, "string")


# --------------------------------------------------------------------------- background tasks


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self.progress = initial_progress_text
        self.can_cancel = can_cancel
        self.cancelled = False
        self.finished = False
        self.progress_history: List[str] = [initial_progress_text]

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "progress" and "progress_history" in self.__dict__:
            self.__dict__["progress_history"].append(value)
        object.__setattr__(self, name, value)

    def finish(self) -> None:
        self.finished = True

    def cancel(self) -> None:
        self.cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously so tests can inspect the outcome right away."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        super().__init__(initial_progress_text, can_cancel)
        self.started = False

    def run(self) -> None:
        pass

    def start(self) -> None:
        if self.started:
            raise RuntimeError("Can not call run more than once per thread")
        self.started = True
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        return None


# --------------------------------------------------------------------------- interaction


def core_ui_enabled() -> bool:
    return bool(STATE["ui"])


MAIN_THREAD: List[Callable] = []


def execute_on_main_thread(func: Callable) -> None:
    """Runs ``func`` right away (there is no UI thread in the tests) and records that it went through here."""
    MAIN_THREAD.append(func)
    func()


def get_text_line_input(prompt: str, title: str) -> Optional[str]:
    return _answer("get_text_line_input", (prompt, title))


def get_choice_input(prompt: str, title: str, choices: List[str]) -> Optional[int]:
    return _answer("get_choice_input", (prompt, title, list(choices)))


def show_message_box(title: str, text: str, buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
                     icon: MessageBoxIcon = MessageBoxIcon.InformationIcon) -> MessageBoxButtonResult:
    MESSAGES.append((title, text, buttons, icon))
    return MessageBoxButtonResult.OKButton


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((None, title, contents, plaintext))


# --------------------------------------------------------------------------- types and the type parser


class QualifiedName:
    def __init__(self, name: Any = None, join: str = "::") -> None:
        self.name = str(name or "")

    def __str__(self) -> str:
        return self.name

    def __repr__(self) -> str:
        return f"<QualifiedName {self.name}>"

    def __eq__(self, other: object) -> bool:
        return str(self) == str(other)

    def __hash__(self) -> int:
        return hash(self.name)


class Type:
    """Minimal type object: the C text it was parsed from, its class, width and pointer target."""

    def __init__(self, text: str, type_class: TypeClass = TypeClass.StructureTypeClass, width: Optional[int] = None,
                 target: Optional["Type"] = None) -> None:
        self.text = text
        self.type_class = type_class
        self.width = width
        self.target = target

    def immutable_copy(self) -> "Type":
        return self

    def __str__(self) -> str:
        return self.text

    def __repr__(self) -> str:
        return f"<type: {self.text}>"

    @staticmethod
    def pointer(arch: "Architecture", type: "Type", const: Any = False, volatile: Any = False, ref_type: Any = None,
                width: Optional[int] = None) -> "Type":
        if arch is None and width is None:
            raise ValueError("Must specify either an architecture or a width to create a pointer")
        size = width if width is not None else arch.address_size
        return Type(f"{type.text}*", TypeClass.PointerTypeClass, size, type)


class TypeParserError:
    def __init__(self, severity: TypeParserErrorSeverity, message: str, file_name: str = "", line: int = 0,
                 column: int = 0) -> None:
        self.severity = severity
        self.message = message
        self.file_name = file_name
        self.line = line
        self.column = column

    def __str__(self) -> str:
        return f"error: {self.file_name}: {self.line}:{self.column} {self.message}\n"


class ParsedType:
    def __init__(self, name: Any, type: Type, is_user: bool) -> None:
        self.name = QualifiedName(name)
        self.type = type
        self.is_user = is_user


class TypeParserResult:
    def __init__(self, types: List[ParsedType], variables: List[ParsedType], functions: List[ParsedType]) -> None:
        self.types = types
        self.variables = variables
        self.functions = functions


class BasicTypeParserResult:
    def __init__(self, types: Dict[QualifiedName, Type], variables: Dict[QualifiedName, Type],
                 functions: Dict[QualifiedName, Type]) -> None:
        self.types = types
        self.variables = variables
        self.functions = functions


_DEFINITION = re.compile(r"^(?:struct|union|enum)\s+([A-Za-z_]\w*)\s*(?::\s*\w+\s*)?$", re.M)
_TYPEDEF = re.compile(r"^typedef\b[^;{}]*?\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\])*\s*;", re.M)
_CAPS = re.compile(r"\b(?:[A-Z][A-Z0-9_]+)\b")
_C_WORDS = frozenset({"VOID"})


def _check_source(kind: str, text: str) -> None:
    PARSES.append((kind, text))
    for token in STATE["reject"].get(kind, ()):
        if token in text:
            raise SyntaxError(f"{kind}: unsupported syntax {token!r}")
    depth = 0
    for char in text:
        depth += {"{": 1, "}": -1}.get(char, 0)
        if depth < 0:
            break
    if depth != 0:
        raise SyntaxError(f"{kind}: unbalanced braces")


def _defined_names(text: str) -> List[str]:
    names = _DEFINITION.findall(text) + _TYPEDEF.findall(text)
    return list(dict.fromkeys(names))


class _TypeParserMeta(type):
    @property
    def default(cls) -> "TypeParser":
        if not STATE["isolated"]:
            raise AttributeError("no default type parser")
        return TypeParser()


class TypeParser(metaclass=_TypeParserMeta):
    def parse_types_from_source(self, source: str, file_name: str, platform: "Platform",
                                existing_types: Any = None, options: Optional[List[str]] = None,
                                include_dirs: Optional[List[str]] = None,
                                auto_type_source: str = "") -> Tuple[Optional[TypeParserResult], List[TypeParserError]]:
        try:
            _check_source("isolated", source)
        except SyntaxError as exc:
            return None, [TypeParserError(TypeParserErrorSeverity.ErrorSeverity, str(exc), file_name, 1, 1)]
        types = [ParsedType(name, Type(f"struct {name}"), True) for name in _defined_names(source)]
        return TypeParserResult(types, [], []), [TypeParserError(TypeParserErrorSeverity.WarningSeverity, "note")]


class Architecture:
    def __init__(self, name: str, address_size: int = 8) -> None:
        self.name = name
        self.address_size = address_size

    def __repr__(self) -> str:
        return f"<arch: {self.name}>"


class _PlatformMeta(type):
    def __getitem__(cls, value: str) -> "Platform":
        if str(value) not in PLATFORMS:
            raise KeyError(f"'{value}' is not a valid platform")
        return PLATFORMS[str(value)]


class Platform(metaclass=_PlatformMeta):
    def __init__(self, arch: Optional[Architecture] = None, handle: Any = None, name: str = "windows-x86_64",
                 types: Optional[Dict[str, Type]] = None) -> None:
        self.arch = arch
        self.name = name
        self.types = dict(types or {})

    def get_type_by_name(self, name: Any) -> Optional[Type]:
        return self.types.get(str(name))


# --------------------------------------------------------------------------- core objects


class Symbol:
    def __init__(self, sym_type: SymbolType, addr: int, short_name: str, full_name: Optional[str] = None,
                 raw_name: Optional[str] = None, binding: Any = None, namespace: Any = None,
                 ordinal: int = 0) -> None:
        self.type = sym_type
        self.address = addr
        self.name = short_name
        self.short_name = short_name
        self.full_name = full_name or short_name
        self.raw_name = raw_name or short_name
        self.auto = False

    def __repr__(self) -> str:
        return f"<{self.type.name}: {self.name} @ {self.address:#x}{' (auto)' if self.auto else ''}>"


class Segment:
    def __init__(self, start: int, end: int, flags: int = SegmentFlag.SegmentReadable) -> None:
        self.start = start
        self.end = end
        self.flags = int(flags)

    @property
    def length(self) -> int:
        return self.end - self.start


class FileMetadata:
    def __init__(self, filename: str = "") -> None:
        self.filename = filename
        self.view = "Linear:PE"
        self.navigations: List[Tuple[str, int]] = []

    def navigate(self, view: str, offset: int) -> bool:
        self.navigations.append((view, offset))
        return True


class TagType:
    def __init__(self, name: str, icon: str) -> None:
        self.name = name
        self.icon = icon


class Tag:
    def __init__(self, tag_type: TagType, data: str) -> None:
        self.type = tag_type
        self.data = data


class OffsetWithConfidence:
    def __init__(self, value: int, confidence: int = 255) -> None:
        self.value = value
        self.confidence = confidence

    def __int__(self) -> int:
        return self.value


class BasicBlock:
    def __init__(self, function: "Function", start: int, end: int) -> None:
        self.function = function
        self.start = start
        self.end = end
        self.arch = function.arch


class DataVariable:
    def __init__(self, view: "BinaryView", address: int, type: Type, auto_discovered: bool) -> None:
        self.view = view
        self.address = address
        self.type = type
        self.auto_discovered = auto_discovered
        self.name: Optional[str] = None


class Variable:
    def __init__(self, name: str, var_type: Optional[Type] = None) -> None:
        self.name = name
        self.type = var_type

    def __repr__(self) -> str:
        return f"<var {self.name}>"


class RegisterValue:
    def __init__(self, value: int = 0, offset: int = 0,
                 type: RegisterValueType = RegisterValueType.UndeterminedValue) -> None:
        self.value = value
        self.offset = offset
        self.type = type


class MediumLevelILInstruction:
    def __init__(self, vars_written: Sequence[Variable]) -> None:
        self.vars_written = list(vars_written)


class LowLevelILInstruction:
    def __init__(self, address: int, mlil: Optional[MediumLevelILInstruction]) -> None:
        self.address = address
        self._mlil = mlil

    @property
    def mlil(self) -> Optional[MediumLevelILInstruction]:
        return self._mlil


class Function:
    """A function made of ``(address, bytes)`` instructions, with scripted IL variables and register values."""

    def __init__(self, view: "BinaryView", start: int, instructions: Sequence[Tuple[int, bytes]] = (), *,
                 name: Optional[str] = None, arch: Optional[Architecture] = None, user_name: bool = False) -> None:
        self._view = view
        self._start = start
        self._arch = arch
        self._instructions = [(addr, bytes(code)) for addr, code in instructions]
        for addr, code in self._instructions:
            view._write(addr, code)
        self.comments: Dict[int, str] = {}
        self.has_user_type = False
        self.user_type: Optional[Type] = None
        self.written: Dict[int, List[Variable]] = {}
        self.register_values: Dict[Tuple[int, str], int] = {}
        self.user_vars: Dict[str, Tuple[Type, str]] = {}
        self.llil: Dict[int, Any] = {}  # scripted LLIL instructions (call targets) by address
        self.mlil: Any = None  # scripted MLIL (an object with .instructions)
        self.stack_adjustment = OffsetWithConfidence(0, 0)
        self.tag_map: Dict[int, List[Tag]] = {}
        self.use_basic_blocks = True
        label = name or f"sub_{start:x}"
        self._symbol = Symbol(SymbolType.FunctionSymbol, start, label)
        self._symbol.auto = not user_name

    @property
    def type(self) -> Optional[Type]:
        return self.user_type

    @property
    def basic_blocks(self) -> List[BasicBlock]:
        if not self.use_basic_blocks:
            raise AttributeError("basic_blocks")
        if not self._instructions:
            return []
        start = min(a for a, _c in self._instructions)
        end = max(a + len(c) for a, c in self._instructions)
        return [BasicBlock(self, start, end)]

    def add_tag(self, tag_type: str, data: str, addr: Optional[int] = None, auto: bool = False,
                arch: Optional[Architecture] = None) -> None:
        found = self._view.get_tag_type(tag_type)
        if found is None:
            return
        self.tag_map.setdefault(addr, []).append(Tag(found, data))
        self._view.mutations.append(("tag", addr))

    def get_tags_at(self, addr: int, arch: Optional[Architecture] = None, auto: Optional[bool] = None) -> List[Tag]:
        return list(self.tag_map.get(addr, []))

    def remove_user_address_tags_of_type(self, addr: int, tag_type: str, arch: Any = None) -> None:
        self.tag_map[addr] = [t for t in self.tag_map.get(addr, []) if t.type.name != tag_type]
        if not self.tag_map[addr]:
            del self.tag_map[addr]

    @property
    def tags(self) -> List[Tuple[Optional[Architecture], int, Tag]]:
        """Like Binary Ninja's TagList: ``(arch, address, tag)`` of every address tag."""
        return [(self.arch, addr, tag) for addr, tags in sorted(self.tag_map.items()) for tag in tags]

    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def start(self) -> int:
        return self._start

    @property
    def arch(self) -> Optional[Architecture]:
        return self._arch or self._view.arch

    @property
    def symbol(self) -> Symbol:
        return self._view.user_symbols.get(self._start) or self._symbol

    @property
    def name(self) -> str:
        return self.symbol.name

    @name.setter
    def name(self, value: str) -> None:
        self._view.define_user_symbol(Symbol(SymbolType.FunctionSymbol, self._start, value))

    @property
    def instructions(self) -> Iterator[Tuple[List[Any], int]]:
        for addr, _code in self._instructions:
            yield [], addr

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        self._view.mutations.append(("comment", addr))
        self.comments[addr] = comment

    def set_user_type(self, value: Any) -> None:
        if isinstance(value, str):
            value, _ = self._view.parse_type_string(value)
        self.user_type = value.immutable_copy()
        self.has_user_type = True
        self._view.mutations.append(("function_type", self._start))

    def get_low_level_il_at(self, addr: int, arch: Optional[Architecture] = None) -> Optional[LowLevelILInstruction]:
        if addr in self.llil:
            return self.llil[addr]
        if addr not in dict(self._instructions):
            return None
        written = self.written.get(addr)
        return LowLevelILInstruction(addr, None if written is None else MediumLevelILInstruction(written))

    def get_reg_value_at(self, addr: int, reg: str, arch: Optional[Architecture] = None) -> RegisterValue:
        if (addr, reg) in self.register_values:
            return RegisterValue(self.register_values[(addr, reg)], 0, RegisterValueType.ConstantValue)
        return RegisterValue(0, 0, RegisterValueType.UndeterminedValue)

    def is_var_user_defined(self, var: Variable) -> bool:
        return var.name in self.user_vars

    def create_user_var(self, var: Variable, var_type: Any, name: str, ignore_disjoint_uses: bool = False) -> None:
        if isinstance(var_type, str):
            var_type, _ = self._view.parse_type_string(var_type)
        self.user_vars[var.name] = (var_type, name)
        var.type = var_type
        self._view.mutations.append(("user_var", var.name))


class BinaryView:
    """Bytearray-backed view with the subset of BinaryView used by the plugin."""

    def __init__(self, data: bytes = b"", *, start: int = 0, arch: Optional[str] = "x86_64",
                 platform: Optional[Platform] = None, view_type: str = "Mapped", filename: str = "sample.bin",
                 parent_view: Optional["BinaryView"] = None, address_size: Optional[int] = None) -> None:
        bits = {"x86": 4, "x86_64": 8}.get(arch or "", 8)
        self.arch = Architecture(arch, bits) if arch else None
        self.address_size = address_size if address_size is not None else bits
        self.platform = platform
        self.view_type = view_type
        self.file = FileMetadata(filename)
        self.parent_view = parent_view
        self._start = start
        self._data = bytearray(data)
        self.segments: List[Segment] = [Segment(start, start + len(data))] if data else []
        self.functions: List[Function] = []
        self.user_symbols: Dict[int, Symbol] = {}
        self.symbols: List[Symbol] = []
        self.types: Dict[str, Type] = {}
        self.auto_types: set = set()
        self.data_vars: Dict[int, DataVariable] = {}
        self.metadata: Dict[str, Any] = {}
        self.comments: Dict[int, str] = {}
        self.undo_groups = 0
        self.in_transaction = False
        self.mutations: List[tuple] = []
        self.instruction_lengths: Dict[int, int] = {}
        self.tag_types_by_name: Dict[str, TagType] = {}

    # -- geometry / bytes
    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def _write(self, addr: int, code: bytes) -> None:
        offset = addr - self._start
        if offset < 0:
            raise ValueError("instruction below the view start")
        if offset + len(code) > len(self._data):
            self._data.extend(b"\x00" * (offset + len(code) - len(self._data)))
            if self.segments:
                self.segments[0].end = self.end
            else:
                self.segments.append(Segment(self._start, self.end))
        self._data[offset:offset + len(code)] = code

    def read(self, addr: int, length: int) -> bytes:
        lo = max(addr, self._start) - self._start
        hi = min(addr + length, self.end) - self._start
        return bytes(self._data[lo:hi]) if hi > lo else b""

    def get_instruction_length(self, addr: int, arch: Optional[Architecture] = None) -> int:
        for func in self.functions:
            for start, code in func._instructions:
                if start == addr:
                    return self.instruction_lengths.get(addr, len(code))
        return 0

    def get_segment_at(self, addr: int) -> Optional[Segment]:
        return next((s for s in self.segments if s.start <= addr < s.end), None)

    def add_user_segment(self, start: int, length: int, data_offset: int, data_length: int,
                         flags: SegmentFlag) -> None:
        self.segments.append(Segment(start, start + length, flags))
        self.mutations.append(("segment", start))

    # -- comments
    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        self.mutations.append(("comment", addr))
        self.comments[addr] = comment

    # -- functions / symbols
    def add_fake_function(self, start: int, instructions: Sequence[Tuple[int, bytes]] = (), **kwargs: Any) -> Function:
        func = Function(self, start, instructions, **kwargs)
        self.functions.append(func)
        return func

    def get_function_at(self, addr: int, plat: Optional[Platform] = None) -> Optional[Function]:
        return next((f for f in self.functions if f.start == addr), None)

    def get_functions_containing(self, addr: int, plat: Optional[Platform] = None) -> List[Function]:
        return [f for f in self.functions
                if any(start <= addr < start + len(code) for start, code in f._instructions)]

    def get_basic_blocks_at(self, addr: int) -> List[BasicBlock]:
        return [b for f in self.get_functions_containing(addr) for b in f.basic_blocks if b.start <= addr < b.end]

    def define_user_symbol(self, sym: Symbol) -> None:
        self.user_symbols[sym.address] = sym
        self.mutations.append(("symbol", sym.address))

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[Symbol]:
        if addr in self.user_symbols:
            return self.user_symbols[addr]
        return next((s for s in self.symbols if s.address == addr), None)

    # -- tags
    def create_tag_type(self, name: str, icon: str) -> TagType:
        found = TagType(name, icon)
        self.tag_types_by_name[name] = found
        return found

    def get_tag_type(self, name: str) -> Optional[TagType]:
        return self.tag_types_by_name.get(name)

    @property
    def tag_types(self) -> Dict[str, TagType]:
        return dict(self.tag_types_by_name)

    # -- strings
    def get_string_at(self, addr: int, partial: bool = False) -> Any:
        raw = self.read(addr, 256)
        end = raw.find(b"\x00")
        if end <= 0:
            return None

        class _StringReference:
            value = raw[:end].decode("latin-1")
        return _StringReference()

    def get_symbols_of_type(self, sym_type: SymbolType, start: Optional[int] = None, length: Optional[int] = None,
                            namespace: Any = None) -> List[Symbol]:
        return [s for s in self.symbols if s.type == sym_type]

    # -- data variables
    def get_data_var_at(self, addr: int) -> Optional[DataVariable]:
        return self.data_vars.get(addr)

    def define_user_data_var(self, addr: int, var_type: Any, name: Any = None) -> Optional[DataVariable]:
        if isinstance(var_type, str):
            var_type, _ = self.parse_type_string(var_type)
        var = DataVariable(self, addr, var_type, False)
        var.name = None if name is None else str(name)
        self.data_vars[addr] = var
        self.mutations.append(("data_var", addr))
        return var

    # -- types
    def get_type_by_name(self, name: Any) -> Optional[Type]:
        return self.types.get(str(name))

    def is_type_auto_defined(self, name: Any) -> bool:
        return str(name) in self.auto_types

    def define_user_type(self, name: Any, type_obj: Any) -> None:
        if isinstance(type_obj, str):
            type_obj, parsed = self.parse_type_string(type_obj)
            name = name or parsed
        self.types[str(name)] = type_obj
        self.auto_types.discard(str(name))
        self.mutations.append(("type", str(name)))

    def define_user_types(self, types: Sequence[Tuple[Any, Any]], progress_func: Optional[Callable]) -> None:
        for name, type_obj in types:
            self.define_user_type(name, type_obj)

    def _knows(self, name: str) -> bool:
        return name in self.types or (self.platform is not None and self.platform.get_type_by_name(name) is not None)

    def parse_types_from_string(self, text: str, options: Optional[List[str]] = None,
                                include_dirs: Optional[List[str]] = None,
                                import_dependencies: bool = True) -> BasicTypeParserResult:
        if not isinstance(text, str):
            raise ValueError("Source must be a string")
        _check_source("view", text)
        defined = _defined_names(text)
        for name in defined:
            if self.platform is not None and self.platform.get_type_by_name(name) is not None and \
                    STATE.get("redefinition_errors"):
                raise SyntaxError(f"redefinition of '{name}'")
        types = {QualifiedName(name): Type(f"struct {name}") for name in defined}
        return BasicTypeParserResult(types, {}, {})

    def parse_type_string(self, text: str, import_dependencies: bool = True) -> Tuple[Type, QualifiedName]:
        if not isinstance(text, str):
            raise ValueError("Source must be a string")
        _check_source("string", text)
        if text.rstrip().endswith(";"):
            raise SyntaxError("parse_type_string takes one declaration without ';'")
        for word in _CAPS.findall(text):
            if word not in _C_WORDS and not self._knows(word):
                raise SyntaxError(f"unknown type name '{word}'")
        head = text.split("(", 1)[0]
        names = re.findall(r"[A-Za-z_]\w*", head)
        name = names[-1] if names else ""
        if "(" in text:
            return Type(text, TypeClass.FunctionTypeClass), QualifiedName(name)
        if "[" in text:
            return Type(text, TypeClass.ArrayTypeClass), QualifiedName(name)
        if "*" in text:
            return Type(text, TypeClass.PointerTypeClass, self.address_size), QualifiedName(name)
        return Type(text), QualifiedName(name)

    # -- metadata
    def store_metadata(self, key: str, md: Any, flags: Any = None, isAuto: Optional[bool] = None) -> None:
        self.metadata[key] = md

    def query_metadata(self, key: str) -> Any:
        if key not in self.metadata:
            raise KeyError(key)
        return self.metadata[key]

    # -- undo
    @contextmanager
    def undoable_transaction(self):
        self.undo_groups += 1
        self.in_transaction = True
        try:
            yield
        finally:
            self.in_transaction = False

    # -- reports
    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        REPORTS.append((self, title, contents, plaintext))


FakeBinaryView = BinaryView
