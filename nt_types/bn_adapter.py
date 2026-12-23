"""Binary Ninja glue: turn views into core inputs and apply core results as types, comments, tags and symbols."""

from __future__ import annotations

import difflib
import json
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple

import binaryninja as bn

from .core import headers, pe, prototypes, syscalls
from .core.builds import DEFAULT_BUILD
from .core.cparser import parse_declarations, render_declarations
from .core.detector import ARCH_BITNESS, SegmentFields, TebReference, classify, decode_segment_access
from .core.errors import ParseError
from .core.layout import TypeTable
from .core.reader import SourceReader
from .core.report import COMMENT_PREFIX, access_comment, merge_comment

__all__ = [
    "ACCESS_TAG",
    "AccessSummary",
    "ImportSummary",
    "LOGGER_NAME",
    "METADATA_KEY",
    "PeSummary",
    "PrototypeSummary",
    "PrototypeTarget",
    "RemovalSummary",
    "ResolvedPointerSummary",
    "STATE_KEY",
    "STATE_VERSION",
    "SYSCALL_TAG",
    "SharedDataResult",
    "TypeImportError",
    "annotate_accesses",
    "apply_pe_headers",
    "apply_prototype_at",
    "apply_prototypes",
    "ask_choice",
    "ask_text",
    "close_matches",
    "collect_prototype_targets",
    "define_aliases",
    "define_shared_data",
    "ensure_support_types",
    "find_accesses",
    "function_bitness",
    "image_is_kernel",
    "image_kind",
    "import_types",
    "is_default_name",
    "log",
    "navigate",
    "remove_annotations",
    "run_on_main_thread",
    "show_message",
    "show_report",
    "type_resolved_pointers",
    "undo_group",
    "ui_enabled",
    "view_bitness",
    "view_is_ntdll",
]

LOGGER_NAME = "NT Types"
#: View metadata: versioned JSON state, ``{"format": "nt-types-state", "version": 1, "defined_types": [...]}``
#: (``defined_types``: the types this plugin defined; they may be replaced on a later import).
STATE_KEY = "nt_types.state"
STATE_VERSION = 1
_STATE_FORMAT = "nt-types-state"
#: Older view metadata: a plain list of the defined type names.  Still read (as version 0), never written.
METADATA_KEY = "nt_types.defined_types"
SHARED_DATA_SIZE = 0x1000
SHARED_DATA_NAME = "SharedUserData"
ACCESS_TAG = "NT Types: FS/GS access"
SYSCALL_TAG = "NT Types: direct system call"
_TAG_ICONS = {ACCESS_TAG: "NT", SYSCALL_TAG: "SC"}
_POINTER_NAME = "nt_types_value"
#: Functions whose second argument names an export and whose result points at it.
_RESOLVERS = {"GetProcAddress": 1, "LdrGetProcedureAddress": 1, "LdrGetProcedureAddressEx": 1,
              "LdrGetProcedureAddressForCaller": 1}
#: The ``Ldr*`` resolvers return the address through this argument (``PVOID* ProcedureAddress``).
_RESOLVER_OUTPUT = {"LdrGetProcedureAddress": 3, "LdrGetProcedureAddressEx": 3, "LdrGetProcedureAddressForCaller": 3}


class TypeImportError(RuntimeError):
    """Binary Ninja could not parse the bundled header in any of the supported syntaxes."""


# --------------------------------------------------------------------------- logging / UI


def log(level: str, message: str) -> None:
    writer = {"debug": bn.log_debug, "info": bn.log_info, "warn": bn.log_warn, "error": bn.log_error}[level]
    writer(message, LOGGER_NAME)


def ui_enabled() -> bool:
    check = getattr(bn, "core_ui_enabled", None)
    try:
        return bool(check()) if callable(check) else False
    except Exception:  # never let a UI probe break a command
        return False


def run_on_main_thread(action: Callable[[], None]) -> None:
    """Run ``action`` on the UI thread (background tasks must not open dialogs themselves)."""
    runner = getattr(bn, "execute_on_main_thread", None)
    if callable(runner):
        runner(action)
    else:
        action()


def show_message(title: str, text: str, *, error: bool = False) -> None:
    icon = bn.MessageBoxIcon.ErrorIcon if error else bn.MessageBoxIcon.InformationIcon
    bn.show_message_box(title, text, bn.MessageBoxButtonSet.OKButtonSet, icon)


def show_report(bv, title: str, markdown: str, plaintext: str) -> None:
    shower = getattr(bv, "show_markdown_report", None) if bv is not None else None
    if callable(shower):
        shower(title, markdown, plaintext)
    else:
        bn.show_markdown_report(title, markdown, plaintext)


def ask_choice(prompt: str, title: str, choices: Sequence[str]) -> Optional[int]:
    answer = bn.get_choice_input(prompt, title, list(choices))
    return answer if isinstance(answer, int) and 0 <= answer < len(choices) else None


def ask_text(prompt: str, title: str) -> Optional[str]:
    """The text entered (stripped; ``""`` for an empty OK), or ``None`` when the dialog was cancelled."""
    answer = bn.get_text_line_input(prompt, title)
    if answer is None:
        return None
    if isinstance(answer, bytes):
        answer = answer.decode("utf-8", errors="replace")
    return str(answer).strip()


def navigate(bv, address: int) -> bool:
    """Show ``address`` in the current view (does nothing headless)."""
    metadata = getattr(bv, "file", None)
    mover = getattr(metadata, "navigate", None)
    view = getattr(metadata, "view", None)
    if not callable(mover) or not view or not ui_enabled():
        return False
    try:
        return bool(mover(view, address))
    except Exception:  # navigation is a convenience
        return False


def close_matches(name: str, candidates: Sequence[str], limit: int = 12) -> List[str]:
    """Names in ``candidates`` similar to ``name`` (case-insensitive), best first."""
    lowered = {c.lower(): c for c in candidates}
    found = difflib.get_close_matches(name.lower(), list(lowered), n=limit, cutoff=0.6)
    prefix = [c for c in candidates if c.lower().startswith(name.lower()) and c.lower() not in found]
    return ([lowered[f] for f in found] + prefix)[:limit]


#: Nesting depth of :func:`_undo_group` per (thread, view): each thread's outermost group opens its own step.
_UNDO_DEPTH: Dict[Tuple[int, int], int] = {}


def undo_group(bv):
    """Public form of :func:`_undo_group`: commands that call several helpers wrap them in one undo step."""
    return _undo_group(bv)


@contextmanager
def _undo_group(bv) -> Iterator[None]:
    """One undo step for everything inside, however deeply the helpers nest (only the outermost opens one)."""
    key = (threading.get_ident(), id(bv))
    depth = _UNDO_DEPTH.get(key, 0)
    transaction = getattr(bv, "undoable_transaction", None)
    _UNDO_DEPTH[key] = depth + 1
    try:
        if depth == 0 and callable(transaction):
            with transaction():
                yield
        else:
            yield
    finally:
        if depth == 0:
            _UNDO_DEPTH.pop(key, None)
        else:
            _UNDO_DEPTH[key] = depth


# --------------------------------------------------------------------------- view properties


def _arch_bitness(arch) -> Optional[int]:
    name = getattr(arch, "name", None)
    return ARCH_BITNESS.get(str(name).lower()) if name else None


def view_bitness(bv) -> Optional[int]:
    """32/64 for x86/x64 views, else from the address size (4 or 8 bytes); ``None`` otherwise."""
    bits = _arch_bitness(getattr(bv, "arch", None))
    if bits is not None:
        return bits
    size = getattr(bv, "address_size", None)
    return {4: 32, 8: 64}.get(size) if isinstance(size, int) else None


def function_bitness(func) -> Optional[int]:
    """32/64 for functions in x86/x64 code, ``None`` for other architectures."""
    return _arch_bitness(getattr(func, "arch", None))


def view_is_x86(bv) -> bool:
    return _arch_bitness(getattr(bv, "arch", None)) is not None


def _source(view, address: int) -> SourceReader:
    end = getattr(view, "end", address)
    return SourceReader(lambda offset, length: view.read(address + offset, length), max(end - address, 0))


def image_kind(bv) -> str:
    """``"user"``, ``"kernel"`` or ``"no_teb"`` for the PE image behind ``bv``; ``"user"`` when it is no PE.

    The headers are read from the file of a PE view, or from ``bv.start`` of any
    other view that begins with ``MZ`` (a raw or mapped dump of a driver).  ELF
    and Mach-O views are ``"no_teb"``: their FS/GS hold thread-local storage
    or per-CPU data, not a TEB or KPCR.  Only the DLL names of the imports are
    read (no thunk table is walked).
    """
    if getattr(bv, "view_type", "") in ("ELF", "Mach-O"):
        return "no_teb"
    if getattr(bv, "view_type", "") == "PE":
        raw = getattr(bv, "parent_view", None) or bv
        candidates = [(raw, raw.start, False)]
    else:
        candidates = [(bv, bv.start, True), (bv, bv.start, False)]
    for view, start, mapped in candidates:
        try:
            if bytes(view.read(start, 2) or b"") != b"MZ":
                continue
            source = _source(view, start)
            image = pe.parse_headers(source)
            try:
                imports = pe.parse_imports(source, image, mapped=mapped, thunks=False)
            except ParseError:
                if image.subsystem in pe.NO_TEB_SUBSYSTEMS or image.subsystem == pe.SUBSYSTEM_NATIVE:
                    imports = ()
                else:
                    continue
            return pe.image_kind(image, imports)
        except ParseError as exc:
            log("debug", f"cannot classify the image as user or kernel mode: {exc}")
    return "user"


def image_is_kernel(bv) -> bool:
    """True when the image behind ``bv`` is a kernel-mode PE image (driver, kernel, HAL)."""
    return image_kind(bv) == "kernel"


def _platform_for(bv, bitness: int):
    platform = getattr(bv, "platform", None)
    if platform is not None:
        return platform
    lookup = getattr(bn, "Platform", None)
    name = "windows-x86_64" if bitness == 64 else "windows-x86"
    try:
        return lookup[name] if lookup is not None else None
    except (KeyError, TypeError):
        return None


def _known_type(bv, name: str):
    found = bv.get_type_by_name(name)
    if found is not None:
        return found
    platform = getattr(bv, "platform", None)
    getter = getattr(platform, "get_type_by_name", None)
    try:
        return getter(name) if callable(getter) else None
    except Exception:
        return None


def _view_knows(bv, name: str) -> bool:
    return _known_type(bv, name) is not None


def _type_width(type_obj) -> Optional[int]:
    width = getattr(type_obj, "width", None)
    return width if isinstance(width, int) else None


def _enum_member_count(type_obj) -> Optional[int]:
    members = getattr(type_obj, "members", None)
    try:
        return len(members) if members is not None else None
    except TypeError:
        return None


# --------------------------------------------------------------------------- type import


@dataclass
class ImportSummary:
    defined: List[str] = field(default_factory=list)
    kept: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    aliases: List[str] = field(default_factory=list)
    style: str = ""
    parser: str = ""


def _render(names: Sequence[str], style: str, bitness: int, build: str = DEFAULT_BUILD) -> str:
    text = headers.bundle(names, build)
    if style == "bn":
        return text
    return render_declarations(parse_declarations(text), style=style, bitness=bitness)


def _parse_isolated(bv, text: str, bitness: int) -> Dict[str, object]:
    parser_class = getattr(bn, "TypeParser", None)
    parser = getattr(parser_class, "default", None) if parser_class is not None else None
    platform = _platform_for(bv, bitness)
    if parser is None or platform is None:
        raise TypeImportError("no type parser or platform for an isolated parse")
    result, errors = parser.parse_types_from_source(text, "nt_types.h", platform, None)
    fatal = [e for e in errors or () if int(getattr(e, "severity", 4)) >= 4]
    if result is None or fatal:
        raise TypeImportError("; ".join(str(e).strip() for e in fatal) or "the type parser failed")
    return {str(parsed.name): parsed.type for parsed in result.types}


def _parse_in_view(bv, text: str, bitness: int) -> Dict[str, object]:
    result = bv.parse_types_from_string(text)
    return {str(name): type_obj for name, type_obj in result.types.items()}


_PARSERS: Tuple[Tuple[str, Callable[..., Dict[str, object]]], ...] = (
    ("isolated", _parse_isolated), ("view", _parse_in_view))


def _parse_bundle(bv, names: Sequence[str], bitness: int,
                  build: str = DEFAULT_BUILD) -> Tuple[Dict[str, object], str, str]:
    """Parse the bundle; fall back to less Binary Ninja-specific syntax (same layout) on failure."""
    failures: List[str] = []
    wanted = headers.definable(names, build)
    for style in ("bn", "compat", "portable"):
        text = _render(names, style, bitness, build)
        for parser_name, parse in _PARSERS:
            try:
                parsed = parse(bv, text, bitness)
            except Exception as exc:  # the core raises SyntaxError, older APIs other types
                failures.append(f"{style}/{parser_name}: {exc}")
                continue
            missing = [n for n in wanted if n not in parsed]
            if missing:
                failures.append(f"{style}/{parser_name}: no result for {', '.join(missing)}")
                continue
            return parsed, style, parser_name
    raise TypeImportError("Binary Ninja rejected the NT type definitions:\n" + "\n".join(failures))


def _query(bv, key: str):
    """``bv``'s metadata under ``key``; ``None`` when there is none (or the API fails)."""
    query = getattr(bv, "query_metadata", None)
    try:
        return query(key) if callable(query) else None
    except Exception:  # KeyError when the key is absent; anything else counts as absent too
        return None


def _read_state(raw) -> Tuple[Set[str], bool]:
    """``(defined_types, newer)`` of the versioned state.

    Missing or corrupt data, another format and an unknown older version count
    as empty (logged at debug level).  State written by a newer version of the
    plugin counts as empty too, but ``newer`` is True: it is then never
    overwritten, so that the newer version finds it unchanged after an upgrade.
    """
    if raw is None:
        return set(), False
    try:
        state = json.loads(raw) if isinstance(raw, (str, bytes, bytearray)) else None
    except (ValueError, RecursionError) as exc:  # json.JSONDecodeError, undecodable bytes, absurd nesting
        log("debug", f"ignoring unreadable {STATE_KEY} metadata: {exc}")
        return set(), False
    version = state.get("version") if isinstance(state, dict) else None
    if not isinstance(state, dict) or state.get("format") != _STATE_FORMAT or not isinstance(version, int) \
            or isinstance(version, bool):
        log("debug", f"ignoring {STATE_KEY} metadata that is not nt-types state")
        return set(), False
    if version != STATE_VERSION:
        log("debug", f"ignoring {STATE_KEY} metadata of version {version} (this version reads {STATE_VERSION})")
        return set(), version > STATE_VERSION
    names = state.get("defined_types")
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        log("debug", f"ignoring {STATE_KEY} metadata without a list of type names")
        return set(), False
    return set(names), False


def _defined_by_us(bv) -> Set[str]:
    """Names of the types this plugin defined in ``bv``: the versioned state plus the older plain list."""
    names, _newer = _read_state(_query(bv, STATE_KEY))
    legacy = _query(bv, METADATA_KEY)  # version 0: a plain list, carried over into the versioned state
    if isinstance(legacy, (list, tuple)):
        names |= {str(v) for v in legacy}
    return names


def _remember(bv, names: Sequence[str]) -> None:
    store = getattr(bv, "store_metadata", None)
    if not callable(store):
        return
    if _read_state(_query(bv, STATE_KEY))[1]:
        log("debug", f"{STATE_KEY} metadata of a newer version of this plugin left unchanged")
        return
    state = {"format": _STATE_FORMAT, "version": STATE_VERSION,
             "defined_types": sorted(_defined_by_us(bv) | set(names))}
    store(STATE_KEY, json.dumps(state))


def _expected_sizes(names: Sequence[str], bitness: int, build: str = DEFAULT_BUILD) -> Dict[str, int]:
    table = TypeTable.from_text(headers.bundle(names, build))
    sizes = {}
    for name in names:
        if headers.definitions(build)[name].kind == "enum":
            continue
        sizes[name] = table.layout(name, headers.implied_bitness(name) or bitness).size
    return sizes


def _define(bv, to_define: Sequence[Tuple[str, object]]) -> None:
    definer = getattr(bv, "define_user_types", None)
    if callable(definer):
        definer(list(to_define), None)
    else:
        for name, type_obj in to_define:
            bv.define_user_type(name, type_obj)


def import_types(bv, names: Sequence[str], *, replace_user_types: bool = False,
                 bitness: Optional[int] = None, build: str = DEFAULT_BUILD) -> ImportSummary:
    """Define ``names`` and every bundled type they use as user types of ``bv``.

    Types this plugin defined before and types Binary Ninja added automatically
    are replaced; other existing user types are kept unless
    ``replace_user_types`` is set (a size mismatch is reported as a warning).
    Opaque types (``_KTHREAD``) are only declared, never defined.  ``build``
    selects the Windows build whose layouts the PEB, TEB, loader, KPCR and
    shared-data structures follow (see :mod:`core.builds`).
    """
    bits = bitness or view_bitness(bv) or 64
    members = headers.closure(names, build)
    parsed, style, parser_name = _parse_bundle(bv, members, bits, build)
    ours = _defined_by_us(bv)
    sizes = _expected_sizes(headers.definable(members, build), bits, build)
    summary = ImportSummary(style=style, parser=parser_name)
    to_define = []
    for name in headers.definable(members, build):
        existing = bv.get_type_by_name(name)
        if existing is not None and name not in ours and not replace_user_types:
            auto = getattr(bv, "is_type_auto_defined", None)
            if not (callable(auto) and auto(name)):
                summary.kept.append(name)
                width = _type_width(existing)
                if width is not None and name in sizes and width != sizes[name]:
                    summary.warnings.append(f"kept the existing {name} ({width:#x} bytes); nt-types expects "
                                            f"{sizes[name]:#x} bytes, so structures embedding it may be wrong")
                continue
        to_define.append((name, parsed[name]))
    with _undo_group(bv):
        _define(bv, to_define)
        summary.defined = [name for name, _ in to_define]
        _remember(bv, summary.defined)
    if style != "bn":
        summary.warnings.append(f"Binary Ninja rejected the annotated syntax; used the '{style}' fallback "
                                "(offset pointers or explicit pointer widths are not shown)")
    log("debug", f"type import used the {style} syntax and the {parser_name} parser")
    return summary


def define_aliases(bv, bitness: int) -> List[str]:
    """Define ``PEB``/``PPEB``, ``TEB``/``PTEB``, ... for the view's native structures; returns the defined names.

    Only structures the view already has get aliases (``KPCR`` only after a
    kernel-mode import), and names the view or its platform already know are
    left alone.
    """
    known = [alias for alias, target, _text in headers.alias_declarations(bitness)
             if _view_knows(bv, alias) or bv.get_type_by_name(target) is None]
    wanted = headers.alias_declarations(bitness, skip=known)
    if not wanted:
        return []
    result = bv.parse_types_from_string("\n".join(text for _a, _t, text in wanted))
    parsed = {str(name): type_obj for name, type_obj in result.types.items()}
    to_define = [(alias, parsed[alias]) for alias, _t, _x in wanted if alias in parsed]
    with _undo_group(bv):
        _define(bv, to_define)
        _remember(bv, [n for n, _ in to_define])
    return [n for n, _ in to_define]


def _pointer_type(bv, type_name: str):
    base = type_name.rstrip("*").strip()
    type_obj, _name = bv.parse_type_string(f"struct {base}* {_POINTER_NAME}")
    return type_obj


def _named_type(bv, text: str):
    type_obj, _name = bv.parse_type_string(_declarator(text))
    return type_obj


def _declarator(text: str) -> str:
    """``"struct X[3]"`` -> ``"struct X nt_types_value[3]"`` (Binary Ninja wants a declarator name)."""
    if text.endswith("]"):
        base, _, dims = text.partition("[")
        return f"{base} {_POINTER_NAME}[{dims}"
    return f"{text} {_POINTER_NAME}"


# --------------------------------------------------------------------------- prototypes


@dataclass(frozen=True)
class PrototypeTarget:
    kind: str  # "function" or "import"
    address: int
    symbol: str
    canonical: str
    function: object = None


@dataclass
class PrototypeSummary:
    functions: int = 0
    imports: int = 0
    kept: int = 0
    up_to_date: int = 0
    skipped: int = 0
    errors: int = 0
    support_types: List[str] = field(default_factory=list)
    replaced_platform_types: List[str] = field(default_factory=list)
    details: List[str] = field(default_factory=list)
    kept_details: List[str] = field(default_factory=list)
    cancelled: bool = False


def _symbol_names(sym) -> List[str]:
    names = []
    for attr in ("name", "short_name", "full_name", "raw_name"):
        value = getattr(sym, attr, None)
        if isinstance(value, str) and value and value not in names:
            names.append(value)
    return names


def _resolve_any(names: Sequence[str]) -> Optional[Tuple[str, str]]:
    for name in names:
        canonical = prototypes.resolve(name)
        if canonical is not None:
            return name, canonical
    return None


def collect_prototype_targets(bv, *, cancelled: Callable[[], bool] = lambda: False,
                              progress: Callable[[int, int], None] = lambda done, total: None
                              ) -> List[PrototypeTarget]:
    """Functions and import address-table entries whose names have a bundled prototype.

    ``cancelled`` is polled per function; once it returns true, the targets
    found so far are returned (and the import symbols are not looked at).
    """
    targets: List[PrototypeTarget] = []
    seen = set()
    functions = list(getattr(bv, "functions", None) or [])
    total = len(functions)
    stopped = False
    for done, func in enumerate(functions):
        if cancelled():
            stopped = True
            break
        progress(done, total)
        names = [getattr(func, "name", "")] + _symbol_names(getattr(func, "symbol", None))
        hit = _resolve_any([n for n in names if n])
        if hit is not None and func.start not in seen:
            seen.add(func.start)
            targets.append(PrototypeTarget("function", func.start, hit[0], hit[1], func))
    getter = getattr(bv, "get_symbols_of_type", None)
    if callable(getter) and not stopped:
        for sym in getter(bn.SymbolType.ImportAddressSymbol) or []:
            hit = _resolve_any(_symbol_names(sym))
            if hit is not None and sym.address not in seen:
                seen.add(sym.address)
                targets.append(PrototypeTarget("import", sym.address, hit[0], hit[1]))
    targets.sort(key=lambda t: (t.address, t.kind))
    return targets


def _smaller_than_bundled(bv, name: str, existing, bitness: int) -> Optional[str]:
    """Why a platform definition of a support type is worse than the bundled one (``None`` when it is not)."""
    support = prototypes.SUPPORT_TYPES[name]
    table = prototypes.support_table(bitness)
    ours_enum = table.enum(name) or (table.enum(support.headers[0].replace("{BITS}", str(bitness)))
                                     if support.headers else None)
    if ours_enum is not None:
        count = _enum_member_count(existing)
        if count is not None and count < len(ours_enum.members):
            return f"{count} members instead of {len(ours_enum.members)}"
        return None
    try:
        ours = table.layout(name, bitness).size
    except (KeyError, ParseError):
        return None
    width = _type_width(existing)
    if width is not None and 0 < width < ours:
        return f"{width:#x} bytes instead of {ours:#x}"
    return None


def ensure_support_types(bv, canonical_names: Sequence[str], bitness: int,
                         replaced: Optional[List[str]] = None, *, build: str = DEFAULT_BUILD) -> List[str]:
    """Define the Windows type names the prototypes use that neither the view nor its platform provides.

    A platform type that is smaller than the bundled one (a truncated
    ``PEB``, an enumeration with fewer members) is replaced by the bundled
    definition; its name and the difference go to ``replaced``.
    """
    used: List[str] = []
    for name in canonical_names:
        for type_name in prototypes.type_names(prototypes.parse(name)):
            if type_name not in used:
                used.append(type_name)
    support = prototypes.support_closure(used)
    missing = []
    for name in support:
        existing = _known_type(bv, name)
        if existing is None:
            missing.append(name)
            continue
        if bv.get_type_by_name(name) is None:  # a platform/type-library definition, not a user type
            why = _smaller_than_bundled(bv, name, existing, bitness)
            if why is not None:
                missing.append(name)
                if replaced is not None:
                    replaced.append(f"{name}: the platform's definition has {why}")
    if not missing:
        return []
    needed_headers = [h for h in prototypes.header_types_for(missing, bitness) if bv.get_type_by_name(h) is None]
    if needed_headers:
        import_types(bv, needed_headers, bitness=bitness, build=build)
    text = prototypes.support_header(missing, bitness)
    if not text.strip():
        return missing
    with _undo_group(bv):
        try:
            result = bv.parse_types_from_string(text)
        except Exception as exc:  # one definition the view rejects (a name clash): define them one by one
            log("warn", f"the support types did not parse together ({exc}); defining them one at a time")
            defined = []
            for name in missing:
                single = prototypes.support_text(name, bitness)
                if not single:
                    defined.append(name)
                    continue
                try:
                    one = bv.parse_types_from_string(single)
                    parsed = {str(n): t for n, t in one.types.items()}
                    if name in parsed:
                        _define(bv, [(name, parsed[name])])
                        defined.append(name)
                except Exception as error:
                    log("warn", f"support type {name} not defined: {error}")
            return defined
        parsed = {str(name): type_obj for name, type_obj in result.types.items()}
        _define(bv, [(name, parsed[name]) for name in missing if name in parsed])
    return missing


def _is_function_pointer(type_obj) -> bool:
    target = getattr(type_obj, "target", None)
    return target is not None and getattr(target, "type_class", None) == bn.TypeClass.FunctionTypeClass


def _same_type(a, b) -> bool:
    if a is None or b is None:
        return False
    try:
        if a == b:
            return True
    except Exception:
        pass
    return str(a) == str(b)


def _stack_adjustment(func) -> Optional[int]:
    adjustment = getattr(func, "stack_adjustment", None)
    if adjustment is None:
        return None
    if getattr(adjustment, "confidence", 255) == 0:
        return None
    value = getattr(adjustment, "value", adjustment)
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def apply_prototypes(bv, targets: Sequence[PrototypeTarget], bitness: int, *,
                     overwrite: bool = False, build: str = DEFAULT_BUILD,
                     cancelled: Callable[[], bool] = lambda: False,
                     progress: Callable[[int, int], None] = lambda done, total: None) -> PrototypeSummary:
    """Give functions their prototype and import slots a pointer-to-prototype type, in one undo step.

    Functions with a user type and imports that already point to a function
    type (for example from a type library) are kept unless ``overwrite``;
    targets that already carry exactly the bundled type count as up to date.
    Exports only the other bitness has (``ARCH_ONLY``) are skipped, and on x86
    a function whose ``ret N`` does not match the prototype is reported, not
    typed (a name collision with another function).  ``cancelled`` is polled
    per target; the summary then says ``cancelled`` and counts the targets
    handled before.
    """
    summary = PrototypeSummary()
    if not targets:
        return summary
    if cancelled():  # not even the support types
        summary.cancelled = True
        return summary
    cache: Dict[str, object] = {}
    hint = "set nt_types.overwritePrototypes to replace it"
    total = len(targets)
    with _undo_group(bv):
        summary.support_types = ensure_support_types(bv, sorted({t.canonical for t in targets}), bitness,
                                                     summary.replaced_platform_types, build=build)
        for done, target in enumerate(targets):
            if cancelled():
                summary.cancelled = True
                break
            progress(done, total)
            label = f"{target.address:#x} {target.kind} {target.symbol}"
            try:
                other = _other_bitness_only(target.canonical, bitness)
                if other is not None:
                    summary.skipped += 1
                    summary.kept_details.append(f"{label}: skipped ({other})")
                    continue
                text = prototypes.render_prototype(target.canonical, bitness)
                if target.canonical not in cache:
                    cache[target.canonical], _ = bv.parse_type_string(text)
                type_obj = cache[target.canonical]
                if target.kind == "function":
                    func = target.function
                    mismatch = _return_pop_mismatch(func, target.canonical, bitness)
                    if mismatch is not None:
                        summary.skipped += 1
                        summary.kept_details.append(f"{label}: skipped ({mismatch}, so this is another function "
                                                    "with the same name)")
                        continue
                    current = getattr(func, "type", None) if getattr(func, "has_user_type", False) else None
                    if _same_type(current, type_obj):
                        summary.up_to_date += 1
                        continue
                    if getattr(func, "has_user_type", False) and not overwrite:
                        summary.kept += 1
                        summary.kept_details.append(f"{label}: kept (it has a user type; {hint})")
                        continue
                    func.set_user_type(type_obj)
                    summary.functions += 1
                    summary.details.append(f"{label}: {text}")
                else:
                    existing = bv.get_data_var_at(target.address)
                    pointer = bn.Type.pointer(bv.arch, type_obj)
                    if existing is not None and _same_type(getattr(existing, "type", None), pointer):
                        summary.up_to_date += 1
                        continue
                    if existing is not None and _is_function_pointer(getattr(existing, "type", None)) \
                            and not overwrite:
                        summary.kept += 1
                        summary.kept_details.append(f"{label}: kept (it already has a function-pointer type, "
                                                    f"for example from a type library; {hint})")
                        continue
                    bv.define_user_data_var(target.address, pointer)
                    summary.imports += 1
                    summary.details.append(f"{label}: pointer to {text}")
            except Exception as exc:  # one bad target must not stop the others
                summary.errors += 1
                summary.details.append(f"{label}: error: {exc}")
                log("warn", f"cannot apply the prototype of {target.canonical} at {target.address:#x}: {exc}")
    return summary


def _return_pop_mismatch(func, canonical: str, bitness: int) -> Optional[str]:
    """Why an x86 function cannot be ``canonical``: its ``ret N`` pops another size (``None`` when it matches)."""
    if bitness != 32:
        return None
    actual = _stack_adjustment(func)
    expected = prototypes.expected_return_pop(canonical)
    if actual is None or expected is None or actual == expected:
        return None
    return f"it returns with ret {actual:#x}; {canonical} pops {expected:#x} bytes"


def _other_bitness_only(canonical: str, bitness: int) -> Optional[str]:
    """Why ``canonical`` does not exist in a ``bitness``-bit ntdll.dll (``None`` when it does)."""
    if prototypes.exported_in(canonical, bitness):
        return None
    return f"{canonical} exists only in the {prototypes.ARCH_ONLY[canonical]}-bit ntdll.dll"


def is_default_name(name: str) -> bool:
    """True for names Binary Ninja makes up (``sub_401000``, ``j_sub_401000``, ``data_401000``) and empty names."""
    if not name:
        return True
    base = name[2:] if name.startswith("j_") else name
    for prefix in ("sub_", "data_"):
        digits = base[len(prefix):]
        if base.startswith(prefix) and digits and all(c in "0123456789abcdefABCDEF" for c in digits):
            return True
    return False


def _symbol_name_at(bv, address: int) -> Optional[str]:
    """The name of the symbol at ``address`` (``None`` when there is none)."""
    getter = getattr(bv, "get_symbol_at", None)
    sym = getter(address) if callable(getter) else None
    if sym is None:
        return None
    name = getattr(sym, "name", None)
    return str(name) if name is not None else ""


def _data_name(bv, address: int, wanted: str) -> Tuple[Optional[str], str]:
    """``(name to give, note)``: a data variable gets ``wanted`` only when it has no name or a default one."""
    current = _symbol_name_at(bv, address)
    if current is None or is_default_name(current):
        return wanted, ""
    return None, current


def _operation_name(il) -> str:
    operation = getattr(il, "operation", None)
    return str(getattr(operation, "name", operation) or "")


def _constant(il) -> Optional[int]:
    if il is None:
        return None
    for attr in ("constant", "value"):
        value = getattr(il, attr, None)
        value = getattr(value, "value", value) if not isinstance(value, int) else value
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return None


def _slot_address(il) -> Optional[int]:
    """The address a ``[slot]`` operand loads from, ``None`` unless it is known.

    A constant (pointer) operation qualifies; any other expression (``esi+0x10``,
    ``ebp-0x10``, ``table+eax*4``) only when data flow gives it a constant value.
    Its ``value`` is otherwise 0 (undetermined) or a stack offset, not an address.
    """
    if il is None:
        return None
    name = _operation_name(il)
    if not name or any(k in name for k in ("CONST", "IMPORT", "EXTERN")):
        return _constant(il)
    value = getattr(il, "value", None)
    kind = getattr(getattr(value, "type", None), "name", None)
    number = getattr(value, "value", None)
    if kind in ("ConstantValue", "ConstantPointerValue") and isinstance(number, int) and not isinstance(number, bool):
        return number
    return None


def _call_target(func, address: int) -> Optional[Tuple[str, int]]:
    """``("function", target)`` for a direct call/jump at ``address``, ``("slot", address)`` for one through memory."""
    getter = getattr(func, "get_low_level_il_at", None)
    if not callable(getter):
        return None
    try:
        il = getter(address)
    except Exception:
        return None
    if il is None or not any(k in _operation_name(il) for k in ("CALL", "JUMP", "TAILCALL", "JMP")):
        return None
    dest = getattr(il, "dest", None)
    name = _operation_name(dest)
    if "LOAD" in name:
        slot = _slot_address(getattr(dest, "src", None))
        return ("slot", slot) if slot is not None else None
    target = _constant(dest) if "CONST" in name else None
    return ("function", target) if target is not None else None


@dataclass(frozen=True)
class _Site:
    kind: str  # "function", "data"
    address: int
    function: object = None
    note: str = ""


def _prototype_site(bv, address: int) -> _Site:
    func = bv.get_function_at(address)
    if func is not None:
        return _Site("function", address, func)
    containing = list(getattr(bv, "get_functions_containing", lambda a: [])(address) or [])
    if not containing:
        return _Site("data", address)
    owner = containing[0]
    target = _call_target(owner, address)
    owner_name = getattr(owner, "name", "a function")
    if target is None:
        raise ValueError(f"the cursor is inside {owner_name} at {address:#x}; place it on the start of the "
                         "function, on a call or jump to it, or on a data pointer")
    kind, where = target
    if kind == "function":
        callee = bv.get_function_at(where)
        if callee is not None:
            return _Site("function", where, callee, f"the callee of the instruction at {address:#x}")
        return _Site("data", where, None, f"the target of the instruction at {address:#x}")
    return _Site("data", where, None, f"the pointer the instruction at {address:#x} calls through")


def apply_prototype_at(bv, address: int, name: str, bitness: int, *, build: str = DEFAULT_BUILD) -> str:
    """Type the function at ``address`` with ``name``'s prototype, or a data pointer there.

    When ``address`` lies inside a function, the target of the call or jump
    there gets the type (the callee or the import slot it goes through).  A
    function or data variable is renamed only when it has no name or a default
    one (``sub_...``, ``data_...``).  The checks of :func:`apply_prototypes`
    apply: an export only the other bitness has is refused, and so is an x86
    function whose ``ret N`` does not match the prototype.  Returns a one-line
    description.
    """
    canonical = prototypes.resolve(name)
    if canonical is None:
        raise ValueError(f"there is no bundled prototype for {name}")
    other = _other_bitness_only(canonical, bitness)
    if other is not None:
        raise ValueError(f"{other}; this is a {bitness}-bit view")
    site = _prototype_site(bv, address)
    if site.kind == "function":
        mismatch = _return_pop_mismatch(site.function, canonical, bitness)
        if mismatch is not None:
            raise ValueError(f"the function at {site.address:#x} is not {canonical}: {mismatch}")
    elif _code_at(bv, site.address) and not site.note:
        raise ValueError(f"{site.address:#x} is code but not the start of a function; create a function "
                         "there first")
    text = prototypes.render_prototype(canonical, bitness)
    via = f" ({site.note})" if site.note else ""
    with _undo_group(bv):
        ensure_support_types(bv, [canonical], bitness, build=build)
        type_obj, _ = bv.parse_type_string(text)
        if site.kind == "function":
            func = site.function
            func.set_user_type(type_obj)
            current = str(getattr(func, "name", ""))
            if is_default_name(current):
                func.name = name
                renamed = f"; renamed from {current}"
            else:
                renamed = f"; kept the name {current}"
            return f"function at {site.address:#x}{via} typed as {text}{renamed}"
        given, kept = _data_name(bv, site.address, name)
        bv.define_user_data_var(site.address, bn.Type.pointer(bv.arch, type_obj), given)
        label = f"data variable {name}" if given is not None else f"data variable {kept}"
        suffix = "" if given is not None else f"; kept the name {kept}"
        return f"{label} at {site.address:#x}{via} typed as a pointer to {text}{suffix}"


def _code_at(bv, address: int) -> bool:
    getter = getattr(bv, "get_basic_blocks_at", None)
    try:
        return bool(getter(address)) if callable(getter) else False
    except Exception:
        return False


# --------------------------------------------------------------------------- dynamically resolved pointers, syscalls


@dataclass
class ResolvedPointerSummary:
    calls: int = 0
    typed: int = 0
    globals: int = 0
    up_to_date: int = 0
    kept: int = 0
    stubs: int = 0
    ntdll: bool = False
    details: List[str] = field(default_factory=list)
    kept_details: List[str] = field(default_factory=list)
    cancelled: bool = False
    #: stubs named from the selected system-call table (``stubs`` counts every stub)
    named_stubs: int = 0
    #: resolver calls seen but not typed: the name is not a constant string, an ordinal, or an export
    #: without a bundled prototype (each also gets a line in ``unresolved_details``)
    nonconstant_names: int = 0
    ordinal_names: int = 0
    unknown_exports: int = 0
    unresolved_details: List[str] = field(default_factory=list)


def _pointer_constant(il) -> Optional[int]:
    """The address a constant (pointer) operand holds; ``None`` for any other IL (``&var``, a register, ...).

    Every MLIL instruction has a ``value`` (its possible value), so the
    operation decides: only constants, imports and extern pointers qualify.
    """
    name = _operation_name(il)
    if name and not any(k in name for k in ("CONST", "IMPORT", "EXTERN")):
        return None
    return _constant(il)


def _callee_name(bv, func, dest) -> Optional[str]:
    address = _constant(dest)
    if address is None:
        return None
    callee = bv.get_function_at(address)
    if callee is not None:
        return str(getattr(callee, "name", ""))
    sym = bv.get_symbol_at(address) if hasattr(bv, "get_symbol_at") else None
    return str(getattr(sym, "name", "")) if sym is not None else None


def _read_or_empty(bv, address: int, length: int) -> bytes:
    """``bv.read`` that yields ``b""`` where Binary Ninja raises (a negative or otherwise invalid address)."""
    try:
        return bytes(bv.read(address, length) or b"")
    except Exception:
        return b""


def _string_at(bv, address: int) -> Optional[str]:
    getter = getattr(bv, "get_string_at", None)
    if callable(getter):
        try:
            found = getter(address)
            value = getattr(found, "value", None)
            if isinstance(value, str) and value:
                return value
        except Exception:
            pass
    raw = _read_or_empty(bv, address, 256)
    end = raw.find(b"\x00")
    if end <= 0:
        return None
    try:
        return raw[:end].decode("ascii")
    except UnicodeDecodeError:
        return None


def _ansi_string_name(bv, address: int, bitness: int) -> Optional[str]:
    """The text of a constant ``ANSI_STRING`` (``LdrGetProcedureAddress``'s name argument).

    ``None`` when the structure or its buffer cannot be read; ``""`` when its ``Length`` is 0.
    """
    raw = _read_or_empty(bv, address, 16)
    if len(raw) < (16 if bitness == 64 else 8):
        return None
    length = int.from_bytes(raw[0:2], "little")
    if length == 0:
        return ""
    buffer = int.from_bytes(raw[8:16], "little") if bitness == 64 else int.from_bytes(raw[4:8], "little")
    text = _string_at(bv, buffer)
    return text[:length] if text else None


def type_resolved_pointers(bv, functions: Sequence[object], bitness: int, *, syscall_table: str = "none",
                           tags: bool = True, overwrite_variables: bool = False, overwrite_prototypes: bool = False,
                           build: str = DEFAULT_BUILD, cancelled: Callable[[], bool] = lambda: False,
                           progress: Callable[[int, int], None] = lambda done, total: None
                           ) -> ResolvedPointerSummary:
    """Type the results of ``GetProcAddress``/``LdrGetProcedureAddress`` calls with a constant export name,
    and comment (and tag) direct system-call stubs.

    The variable that receives the result (``GetProcAddress``'s return value,
    or the variable whose address is the ``ProcedureAddress`` argument of the
    ``Ldr*`` resolvers) becomes a pointer to the bundled prototype; a global
    the result is stored to (or whose address is that argument) gets that type
    and the name ``p<Export>`` when it has no name or a default one.  A
    variable you typed is kept unless ``overwrite_variables``, a global that
    already has a function-pointer type unless ``overwrite_prototypes``;
    targets that have the type already count as up to date.  The call sites
    come from the code references to the resolvers, so only the functions
    that call them are lifted; without that API every function's MLIL is
    scanned.  In ntdll.dll itself the system-call stubs are its own exports,
    not direct system calls, and are left alone.  ``cancelled`` is polled per
    function of the stub pass and per possible resolver call; the summary
    then says ``cancelled``.  ``progress`` gets ``(done, len(functions))`` in
    the stub pass and ``(calls looked at, 0)`` in the resolver pass.
    """
    summary = ResolvedPointerSummary()
    ntdll = summary.ntdll = view_is_ntdll(bv)
    total = len(functions)
    with _undo_group(bv):
        for done, func in enumerate(functions if not ntdll else ()):
            if cancelled():
                summary.cancelled = True
                return summary
            progress(done, total)
            if function_bitness(func) is not None:
                _comment_syscall_stub(bv, func, syscall_table, tags, summary)
        for done, (func, il, following) in enumerate(_resolver_calls(bv, functions)):
            if cancelled():
                summary.cancelled = True
                break
            progress(done, 0)
            _type_resolver_call(bv, func, il, following, bitness, summary, overwrite_variables=overwrite_variables,
                                overwrite_prototypes=overwrite_prototypes, build=build)
    return summary


def view_is_ntdll(bv) -> bool:
    """True when ``bv`` is ntdll.dll: its file name, or the DLL name of its export directory."""
    name = str(getattr(getattr(bv, "file", None), "filename", "") or "")
    if name.replace("\\", "/").rsplit("/", 1)[-1].lower() == "ntdll.dll":
        return True
    if getattr(bv, "view_type", "") == "PE":
        raw = getattr(bv, "parent_view", None) or bv
        candidates = [(raw, raw.start, False)]
    else:
        candidates = [(bv, bv.start, True), (bv, bv.start, False)]
    for view, start, mapped in candidates:
        try:
            if bytes(view.read(start, 2) or b"") != b"MZ":
                continue
            source = _source(view, start)
            image = pe.parse_headers(source)
            directory = pe.parse_exports(source, image, mapped=mapped)
        except ParseError as exc:
            log("debug", f"cannot read the export directory: {exc}")
            continue
        if directory is not None and str(directory.dll_name or "").lower() == "ntdll.dll":
            return True
    return False


def _resolver_name(name: Optional[str]) -> Optional[str]:
    if not name:
        return None
    base = (prototypes.normalize_symbol(name) or name).rsplit("!", 1)[-1]
    base = base[:-4] if base.endswith("Stub") else base
    return base if base in _RESOLVERS else None


def _resolver_addresses(bv) -> List[int]:
    addresses: List[int] = []
    getter = getattr(bv, "get_symbols_of_type", None)
    if callable(getter):
        for kind in ("ImportAddressSymbol", "ImportedFunctionSymbol", "FunctionSymbol"):
            symbol_type = getattr(bn.SymbolType, kind, None)
            for sym in (getter(symbol_type) or []) if symbol_type is not None else []:
                if any(_resolver_name(n) for n in _symbol_names(sym)) and sym.address not in addresses:
                    addresses.append(sym.address)
    for func in list(getattr(bv, "functions", None) or []):
        if _resolver_name(str(getattr(func, "name", ""))) and func.start not in addresses:
            addresses.append(func.start)
    return addresses


def _resolver_calls(bv, functions: Sequence[object]) -> Iterator[Tuple[object, object, List[object]]]:
    """``(function, MLIL call, the next MLIL instructions)`` of every call that might go to a resolver."""
    refs = getattr(bv, "get_code_refs", None)
    if callable(refs):
        wanted = {id(f) for f in functions}
        # Binary Ninja makes a new Function object for every reference: match by start address first, so
        # each reference compares with the few functions there instead of scanning them all
        by_start: Dict[object, List[object]] = {}
        for f in functions:
            by_start.setdefault(getattr(f, "start", None), []).append(f)
        for address in _resolver_addresses(bv):
            for ref in list(refs(address) or []):
                func = getattr(ref, "function", None)
                if func is None or (id(func) not in wanted
                                    and not any(func == f for f in by_start.get(getattr(func, "start", None), ()))):
                    continue
                llil = func.get_low_level_il_at(ref.address)
                il = getattr(llil, "mlil", None) if llil is not None else None
                if il is None:
                    continue
                owner = getattr(il, "function", None)
                index = getattr(il, "instr_index", None)
                following: List[object] = []
                if owner is not None and isinstance(index, int):
                    for step in range(1, 4):
                        try:
                            following.append(owner[index + step])
                        except (IndexError, KeyError, TypeError, ValueError):
                            break
                yield func, il, following
        return
    for func in functions:
        if function_bitness(func) is None:
            continue
        mlil = getattr(func, "mlil", None)
        instructions = list(getattr(mlil, "instructions", None) or []) if mlil is not None else []
        for index, il in enumerate(instructions):
            yield func, il, instructions[index + 1:index + 4]


def _type_resolver_call(bv, func, il, following: Sequence[object], bitness: int, summary: ResolvedPointerSummary,
                        *, overwrite_variables: bool = False, overwrite_prototypes: bool = False,
                        build: str = DEFAULT_BUILD) -> None:
    if "CALL" not in _operation_name(il):
        return
    callee = _resolver_name(_callee_name(bv, func, getattr(il, "dest", None)))
    if callee is None:
        return
    params = list(getattr(il, "params", None) or [])
    position = _RESOLVERS[callee]
    address = getattr(il, "address", 0)
    # a wrapper or thunk named like the resolver forwards its own argument: not a call site to report
    forwarder = _resolver_name(str(getattr(func, "name", "") or "")) is not None
    pointer = _pointer_constant(params[position]) if len(params) > position else None
    if pointer is None:
        if not forwarder:
            _unresolved(summary, "nonconstant_names", f"{address:#x} {callee}: the name argument is not a constant "
                                                      "(a stack string or a computed name); not typed")
        return
    pointer &= (1 << bitness) - 1  # MLIL sign-extends constants: an upper-half address arrives negative
    # a high word of zero makes it an ordinal: a plain integer (not a pointer operand) is one even where a view
    # based at 0 has readable bytes; a pointer operand is read as a name first (a string low in such a view)
    ordinal = callee == "GetProcAddress" and pointer < 0x10000
    if ordinal and _operation_name(params[position]).endswith("_CONST"):
        _unresolved(summary, "ordinal_names", f"{address:#x} {callee}: by ordinal {pointer}; not typed")
        return
    if callee != "GetProcAddress" and pointer == 0:  # Name NULL: the Ordinal argument names the export
        _unresolved(summary, "ordinal_names", f"{address:#x} {callee}: by ordinal; not typed")
        return
    export = _string_at(bv, pointer) if callee == "GetProcAddress" else _ansi_string_name(bv, pointer, bitness)
    if export == "":  # an ANSI_STRING with Length 0: the loader looks the export up by the Ordinal argument
        ordinal = _pointer_constant(params[2]) if len(params) > 2 else None
        which = f" {ordinal & 0xFFFFFFFF}" if ordinal else ""
        _unresolved(summary, "ordinal_names", f"{address:#x} {callee}: empty name, by ordinal{which}; not typed")
        return
    canonical = prototypes.resolve(export or "")
    if canonical is None:
        if export:
            _unresolved(summary, "unknown_exports", f"{address:#x} {callee}(\"{export}\"): no bundled prototype; "
                                                    "not typed")
        elif ordinal:  # a pointer operand with no name there: still an ordinal
            _unresolved(summary, "ordinal_names", f"{address:#x} {callee}: by ordinal {pointer}; not typed")
        elif not forwarder:
            _unresolved(summary, "nonconstant_names", f"{address:#x} {callee}: the name at {pointer:#x} is not "
                                                      "readable; not typed")
        return
    summary.calls += 1
    label = f"{address:#x} {callee}(\"{export}\")"
    try:
        other = _other_bitness_only(canonical, bitness)
        if other is not None:
            summary.details.append(f"{label}: not typed ({other})")
            return
        ensure_support_types(bv, [canonical], bitness, build=build)
        proto, _ = bv.parse_type_string(prototypes.render_prototype(canonical, bitness))
        pointer_type = bn.Type.pointer(bv.arch, proto)
        if callee in _RESOLVER_OUTPUT:
            _type_output_argument(bv, func, params, _RESOLVER_OUTPUT[callee], pointer_type, canonical, label,
                                  summary, overwrite_variables, overwrite_prototypes)
            return
        outputs = list(getattr(il, "output", None) or [])
        if len(outputs) != 1:
            summary.details.append(f"{label}: the result is not kept in a variable; not typed")
            return
        target = outputs[0]
        _count_variable(summary, label, _retype_variable(func, target, pointer_type, overwrite_variables),
                        f"result typed as a pointer to {canonical}")
        for later in following:
            if "STORE" not in _operation_name(later) or getattr(getattr(later, "src", None), "src", None) != target:
                continue
            where = _pointer_constant(getattr(later, "dest", None))
            if where is None:
                continue
            _type_global(bv, where, pointer_type, canonical, summary, overwrite_prototypes)
            break
    except Exception as exc:  # keep going: one bad call site must not stop the scan
        log("warn", f"cannot type the result of {callee} at {address:#x}: {exc}")


def _unresolved(summary: ResolvedPointerSummary, counter: str, line: str) -> None:
    """Count a resolver call that is seen but not typed, with a detail line saying why."""
    setattr(summary, counter, getattr(summary, counter) + 1)
    summary.unresolved_details.append(line)


def _type_output_argument(bv, func, params: Sequence[object], position: int, pointer_type, canonical: str,
                          label: str, summary: ResolvedPointerSummary, overwrite_variables: bool,
                          overwrite_prototypes: bool) -> None:
    """``LdrGetProcedureAddress(..., &out)``: type ``out`` (a local variable or a global)."""
    argument = params[position] if len(params) > position else None
    if argument is not None and "ADDRESS_OF" in _operation_name(argument):
        var = getattr(argument, "src", None)
        if var is not None:
            _count_variable(summary, label, _retype_variable(func, var, pointer_type, overwrite_variables),
                            f"the variable its ProcedureAddress argument points at typed as a pointer to {canonical}")
            return
    where = _pointer_constant(argument) if argument is not None else None
    if where:
        _type_global(bv, where, pointer_type, canonical, summary, overwrite_prototypes)
        return
    summary.details.append(f"{label}: the ProcedureAddress argument is neither a global nor the address of a "
                           "local variable; not typed")


def _count_variable(summary: ResolvedPointerSummary, label: str, state: str, what: str) -> None:
    if state == "typed":
        summary.typed += 1
        summary.details.append(f"{label}: {what}")
    elif state == "up_to_date":
        summary.up_to_date += 1
    else:
        summary.kept += 1
        summary.kept_details.append(f"{label}: kept the type of the variable you typed (set "
                                    "nt_types.overwriteVariables to replace it)")


def _type_global(bv, where: int, pointer_type, canonical: str, summary: ResolvedPointerSummary,
                 overwrite: bool) -> None:
    existing = bv.get_data_var_at(where)
    current = getattr(existing, "type", None) if existing is not None else None
    if _same_type(current, pointer_type):
        summary.up_to_date += 1
        return
    if _is_function_pointer(current) and not overwrite:
        summary.kept += 1
        summary.kept_details.append(f"{where:#x} global for {canonical}: kept (it already has a function-pointer "
                                    "type; set nt_types.overwritePrototypes to replace it)")
        return
    given, _kept = _data_name(bv, where, f"p{canonical}")
    bv.define_user_data_var(where, pointer_type, given)
    summary.globals += 1
    summary.details.append(f"{where:#x} global holding {canonical} typed")


def _comment_syscall_stub(bv, func, table: str, tags: bool, summary: ResolvedPointerSummary) -> None:
    bitness = function_bitness(func)
    code = bytes(bv.read(func.start, 48) or b"")
    stub = syscalls.find_syscall_stub(code, "x64" if bitness == 64 else "x86")
    if stub is None:
        return
    name = syscalls.service_name(stub.number, table)
    if name:
        known = f" ({name} in Windows 11 24H2 numbering)"
        summary.named_stubs += 1
    elif table == "none":
        known = " (set nt_types.syscallTable to name it)"
    elif syscalls.is_win32k_service(stub.number):
        known = " (win32k service table, not named)"
    else:
        known = ""
    line = f"{COMMENT_PREFIX} direct system call {stub.number:#x} via {stub.gate}{known}"
    func.set_comment_at(func.start, merge_comment(func.get_comment_at(func.start), line))
    if tags:
        _add_tag(bv, func, func.start, SYSCALL_TAG, line)
    summary.stubs += 1
    summary.details.append(f"{func.start:#x} {getattr(func, 'name', '?')}: {line[len(COMMENT_PREFIX) + 1:]}")


# --------------------------------------------------------------------------- PEB / TEB / KPCR accesses


@dataclass
class AccessSummary:
    functions: int = 0
    found: int = 0
    pointers: int = 0
    typed: int = 0
    up_to_date: int = 0
    commented: int = 0
    tagged: int = 0
    kept: int = 0
    errors: int = 0
    skipped_other_arch: int = 0
    total: int = 0
    cancelled: bool = False
    mode: str = "user"
    build: str = DEFAULT_BUILD
    build_dependent: int = 0
    details: List[str] = field(default_factory=list)


def _constant_register(func, address: int, register: str) -> Optional[int]:
    getter = getattr(func, "get_reg_value_at", None)
    if not callable(getter):
        return None
    try:
        value = getter(address, register)
    except Exception:
        return None
    kind = getattr(value, "type", None)
    constant = (bn.RegisterValueType.ConstantValue, bn.RegisterValueType.ConstantPointerValue)
    raw = getattr(value, "value", None)
    return raw if kind in constant and isinstance(raw, int) else None


def _instruction_addresses(bv, func) -> Iterator[Tuple[int, bytes]]:
    """``(address, bytes)`` of the instructions that may carry an FS/GS prefix.

    Each basic block is read once; blocks without a 0x64/0x65 byte are
    skipped and the others are walked by instruction length only, so the cost
    is a few calls per block instead of a disassembly of every instruction.
    """
    blocks = getattr(func, "basic_blocks", None)
    if blocks is None:  # API without basic blocks: fall back to the instruction list
        for _tokens, address in getattr(func, "instructions", None) or []:
            length = bv.get_instruction_length(address, getattr(func, "arch", None))
            if isinstance(length, int) and 0 < length <= 15:
                yield address, bytes(bv.read(address, length) or b"")
        return
    for block in blocks:
        start, end = int(block.start), int(block.end)
        data = bytes(bv.read(start, end - start) or b"")
        if b"\x64" not in data and b"\x65" not in data:
            continue
        arch = getattr(block, "arch", None) or getattr(func, "arch", None)
        address = start
        while address < end:
            length = bv.get_instruction_length(address, arch)
            if not isinstance(length, int) or not 0 < length <= 15:
                break
            chunk = data[address - start:address - start + length]
            if b"\x64" in chunk or b"\x65" in chunk:
                yield address, chunk
            address += length


def find_accesses(bv, func, bitness: int, fields: Optional[SegmentFields] = None,
                  mode: str = "user") -> List[Tuple[int, TebReference]]:
    """FS/GS accesses of a function's instructions, classified as TEB (user) or KPCR (kernel) references."""
    arch = "x86" if bitness == 32 else "x64"
    found: List[Tuple[int, TebReference]] = []
    for address, code in _instruction_addresses(bv, func):
        access = decode_segment_access(code, arch)
        if access is None:
            continue
        base_value = index_value = None
        if access.base is not None and not access.rip_relative:
            base_value = _constant_register(func, address, access.base)
        if access.index is not None:
            index_value = _constant_register(func, address, access.index)
        reference = classify(access, bitness, base_value=base_value, index_value=index_value, fields=fields,
                             mode=mode)
        if reference is not None:
            found.append((address, reference))
    return found


def _variable_type_text(var) -> str:
    return str(getattr(var, "type", "") or "")


def _type_variable(bv, func, address: int, reference: TebReference, overwrite: bool) -> Optional[str]:
    """Give the variable a pointer load writes the pointer type.

    Returns ``"typed"``, ``"kept"`` (a user variable), ``"up_to_date"`` or ``None`` (no single variable).
    """
    llil = func.get_low_level_il_at(address)
    mlil = getattr(llil, "mlil", None) if llil is not None else None
    written = list(getattr(mlil, "vars_written", None) or []) if mlil is not None else []
    if len(written) != 1:
        return None
    assert reference.type_name is not None
    return _retype_variable(func, written[0], _pointer_type(bv, reference.type_name), overwrite)


def _retype_variable(func, var, new_type, overwrite: bool) -> str:
    """Give ``var`` ``new_type``: ``"typed"``, ``"up_to_date"`` (it has it) or ``"kept"`` (user type, no overwrite)."""
    checker = getattr(func, "is_var_user_defined", None)
    if callable(checker) and checker(var):
        if _same_type(getattr(var, "type", None), new_type):
            return "up_to_date"
        if not overwrite:
            return "kept"
    func.create_user_var(var, new_type, var.name)
    return "typed"


def _tag_type(bv, name: str):
    getter = getattr(bv, "get_tag_type", None)
    tag_type = getter(name) if callable(getter) else None
    if tag_type is None:
        creator = getattr(bv, "create_tag_type", None)
        if callable(creator):
            tag_type = creator(name, _TAG_ICONS.get(name, "NT"))
    return tag_type


def _add_tag(bv, func, address: int, tag_name: str, text: str) -> bool:
    if _tag_type(bv, tag_name) is None:
        return False
    remover = getattr(func, "remove_user_address_tags_of_type", None)
    adder = getattr(func, "add_tag", None)
    if not callable(adder):
        return False
    try:
        if callable(remover):
            remover(address, tag_name)
        adder(tag_name, text, address)
        return True
    except Exception as exc:  # tags are a convenience
        log("debug", f"cannot tag {address:#x}: {exc}")
        return False


def _structure_types(bitness: int, mode: str) -> List[str]:
    return [f"PEB{bitness}", f"TEB{bitness}"] if mode == "user" else [f"KPCR{bitness}"]


def annotate_accesses(bv, functions: Sequence[object], *, comments: bool = True, type_variables: bool = True,
                      overwrite: bool = False, tags: bool = False, mode: str = "user",
                      build: str = DEFAULT_BUILD, cancelled: Callable[[], bool] = lambda: False,
                      progress: Callable[[int, int], None] = lambda done, total: None) -> AccessSummary:
    """Comment (and tag) every TEB/KPCR access in ``functions`` and type the variables that receive pointers.

    ``mode`` is ``"user"`` (FS/GS point at the TEB) or ``"kernel"`` (at the
    KPCR).  ``overwrite`` replaces variables the user typed.  Members are
    named, and pointer types defined, with the layouts of Windows ``build``;
    an access to a member another known build lays out differently says so
    in its comment and is counted in ``build_dependent``.
    """
    summary = AccessSummary(mode=mode, total=len(functions), build=build)
    fields = SegmentFields(("TEB32", "TEB64") if mode == "user" else ("KPCR32", "KPCR64"), build)
    types_ready: Dict[int, bool] = {}
    total = len(functions)
    with _undo_group(bv):
        for done, func in enumerate(functions):
            if cancelled():
                summary.cancelled = True
                break
            progress(done, total)
            bitness = function_bitness(func)
            if bitness is None:
                summary.skipped_other_arch += 1
                continue
            summary.functions += 1
            try:
                found = find_accesses(bv, func, bitness, fields, mode)
            except Exception as exc:
                summary.errors += 1
                log("warn", f"cannot scan {getattr(func, 'name', '?')}: {exc}")
                continue
            for address, reference in found:
                summary.found += 1
                summary.build_dependent += bool(reference.layout)
                line = access_comment(reference)
                summary.details.append(f"{address:#x} {getattr(func, 'name', '?')}: {line[len(COMMENT_PREFIX) + 1:]}")
                if comments:
                    func.set_comment_at(address, merge_comment(func.get_comment_at(address), line))
                    summary.commented += 1
                if tags and _add_tag(bv, func, address, ACCESS_TAG, line[len(COMMENT_PREFIX) + 1:]):
                    summary.tagged += 1
                if reference.type_name is None:
                    continue
                summary.pointers += 1
                if not type_variables:
                    continue
                try:
                    if bitness not in types_ready:
                        types_ready[bitness] = False  # a failed import is not retried for every later access
                        import_types(bv, _structure_types(bitness, mode), bitness=bitness, build=build)
                        types_ready[bitness] = True
                    if not types_ready[bitness]:
                        summary.errors += 1
                        continue
                    state = _type_variable(bv, func, address, reference, overwrite)
                except Exception as exc:
                    summary.errors += 1
                    log("warn", f"cannot type the variable at {address:#x}: {exc}")
                    continue
                if state == "typed":
                    summary.typed += 1
                elif state == "kept":
                    summary.kept += 1
                elif state == "up_to_date":
                    summary.up_to_date += 1
    progress(total, total)
    return summary


@dataclass
class RemovalSummary:
    functions: int = 0
    comments: int = 0
    tags: int = 0
    scanned: int = 0
    cancelled: bool = False


def remove_annotations(bv, functions: Sequence[object], *, cancelled: Callable[[], bool] = lambda: False,
                       progress: Callable[[int, int], None] = lambda done, total: None) -> RemovalSummary:
    """Remove this plugin's ``[nt-types]`` comment lines and tags; other comment text stays.

    ``functions`` counts the functions that had any; ``scanned`` the functions
    looked at before ``cancelled`` (polled per function) returned true.
    """
    summary = RemovalSummary()
    total = len(functions)
    with _undo_group(bv):
        for done, func in enumerate(functions):
            if cancelled():
                summary.cancelled = True
                break
            progress(done, total)
            summary.scanned += 1
            comments = dict(getattr(func, "comments", None) or {})
            touched = False
            for address, text in comments.items():
                lines = str(text).splitlines()
                kept = [line for line in lines if not line.startswith(COMMENT_PREFIX)]
                if len(kept) != len(lines):
                    func.set_comment_at(address, "\n".join(kept))
                    summary.comments += len(lines) - len(kept)
                    touched = True
            remover = getattr(func, "remove_user_address_tags_of_type", None)
            getter = getattr(func, "get_tags_at", None)
            if callable(remover):
                for address in _tagged_addresses(func):
                    for tag_name in (ACCESS_TAG, SYSCALL_TAG):
                        tags_here = [t for t in (getter(address) if callable(getter) else [])
                                     if str(getattr(getattr(t, "type", None), "name", "")) == tag_name]
                        if tags_here:
                            remover(address, tag_name)
                            summary.tags += len(tags_here)
                            touched = True
            summary.functions += touched
    progress(summary.scanned, total)
    return summary


def _tagged_addresses(func) -> List[int]:
    try:
        tags = list(getattr(func, "tags", None) or [])  # Binary Ninja's TagList of (arch, address, tag)
    except Exception:
        tags = []
    addresses = []
    for entry in tags:
        address = entry[1] if isinstance(entry, tuple) and len(entry) >= 2 else getattr(entry, "address", None)
        if isinstance(address, int) and address not in addresses:
            addresses.append(address)
    return addresses


# --------------------------------------------------------------------------- KUSER_SHARED_DATA


@dataclass(frozen=True)
class SharedDataResult:
    address: int
    created_segment: bool
    redefined: bool


def define_shared_data(bv, bitness: int, kernel: bool, build: str = DEFAULT_BUILD) -> SharedDataResult:
    """Map (if needed) and type KUSER_SHARED_DATA (in the layout of ``build``) at its fixed address."""
    address = headers.SHARED_DATA_KERNEL_ADDRESS[bitness] if kernel else headers.SHARED_DATA_USER_ADDRESS
    created = False
    with _undo_group(bv):
        import_types(bv, ["KUSER_SHARED_DATA"], bitness=bitness, build=build)
        type_obj = _named_type(bv, "struct KUSER_SHARED_DATA")
        if bv.get_segment_at(address) is None:
            flags = (bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentContainsData
                     | bn.SegmentFlag.SegmentDenyExecute)
            bv.add_user_segment(address, SHARED_DATA_SIZE, 0, 0, flags)
            created = True
        redefined = bv.get_data_var_at(address) is not None
        bv.define_user_data_var(address, type_obj, SHARED_DATA_NAME)
        if created:
            setter = getattr(bv, "set_comment_at", None)
            if callable(setter):
                setter(address, f"{COMMENT_PREFIX} KUSER_SHARED_DATA: its contents are not available statically; "
                                "this segment is a zero-filled placeholder")
    return SharedDataResult(address, created, redefined)


# --------------------------------------------------------------------------- PE headers


@dataclass
class PeSummary:
    bitness: int
    mapped: bool
    defined: List[str] = field(default_factory=list)
    symbols: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    pdb: Optional[str] = None
    cancelled: bool = False


#: Placements and symbols handled between two polls of ``cancelled`` in :func:`apply_pe_headers`.
_PE_POLL = 256


def _short(text: object, limit: int = 64) -> str:
    """``text`` for a label: names from the file are cut to ``limit`` characters (an ellipsis marks the cut)."""
    value = str(text)
    return value if len(value) <= limit else value[:limit - 1] + "…"


def _thunk_array(bits: int, count: int, terminated: bool = True) -> str:
    """The lookup or address table of ``count`` thunks, with its zero terminator when the walk ended at one."""
    return f"struct IMAGE_THUNK_DATA{bits}[{count + 1 if terminated else count}]"


def _capped(result: object) -> bool:
    """True when a ``pe.parse_*`` result says a cap stopped its walk (more entries exist than it lists)."""
    return bool(getattr(result, "truncated", False))


def _terminated(result: object) -> bool:
    """True unless a ``pe.parse_*`` walk says it stopped before the terminator."""
    return bool(getattr(result, "terminated", True))


def _module_base(name: Optional[str]) -> str:
    base = (name or "unknown").rsplit("\\", 1)[-1]
    return base[:-4] if base.lower().endswith((".dll", ".sys", ".exe", ".drv")) else base


def apply_pe_headers(bv, address: int, *, mapped: bool, symbols: bool = True,
                     build: str = DEFAULT_BUILD, cancelled: Callable[[], bool] = lambda: False,
                     progress: Callable[[int, int], None] = lambda done, total: None) -> PeSummary:
    """Type the PE headers at ``address`` and every data directory they describe.

    Headers and directories are read on demand (a memory dump with gaps
    between sections only loses the parts that are really missing).  With
    ``symbols`` the import address table entries get import symbols and the
    exports and TLS callbacks function symbols, so that ``Apply ntdll
    Prototypes`` finds them in raw and mapped dumps; existing symbols are never
    replaced.  In the file layout (``mapped=False``) every symbol is placed at
    the file offset of its RVA; an RVA that no section's file data holds gets
    no symbol (a warning says so).  Names from the file are shortened in the
    labels.  ``cancelled`` is polled every few hundred placements and
    symbols; the summary then says ``cancelled`` and lists what was done.
    """
    source = _source(bv, address)
    image = pe.parse_headers(source)
    bits = image.bitness
    summary = PeSummary(bits, mapped)
    placements: List[Tuple[int, str, str]] = []
    new_symbols: List[Tuple[int, str, str]] = []  # (address, kind, name)
    extra_types: List[str] = []  # generated definitions (truncated structures)
    bases: List[str] = []  # the bundled structures they are cut from (for their dependencies)

    def place(offset: Optional[int], text: str, label: str) -> None:
        if offset is not None:
            placements.append((address + offset, text, label))

    def code_symbol(rva: int, name: str) -> None:
        offset = image.rva_to_offset(rva, mapped=mapped)
        if offset is None:
            summary.warnings.append(f"{name} (RVA {rva:#x}) not named: no section of the "
                                    f"{'image' if mapped else 'file'} holds it")
            return
        new_symbols.append((address + offset, "function", name))

    def string(offset: Optional[int], value: Optional[str], label: str) -> None:
        if offset is not None and value is not None:
            place(offset, f"char[{len(value.encode('latin-1', errors='replace')) + 1}]", label)

    def attempt(what: str, action: Callable[[], None]) -> None:
        try:
            action()
        except ParseError as exc:
            summary.warnings.append(f"{what} not typed: {exc}")

    nt_name = f"IMAGE_NT_HEADERS{bits}"
    place(0, "struct IMAGE_DOS_HEADER", "IMAGE_DOS_HEADER")
    place(image.nt_offset, f"struct {nt_name}", nt_name)
    if image.sections:
        place(image.section_table_offset, f"struct IMAGE_SECTION_HEADER[{len(image.sections)}]",
              f"IMAGE_SECTION_HEADER[{len(image.sections)}]")

    def exports() -> None:
        directory = pe.parse_exports(source, image, mapped=mapped)
        if directory is None:
            return
        place(directory.offset, "struct IMAGE_EXPORT_DIRECTORY", "IMAGE_EXPORT_DIRECTORY")
        string(directory.dll_name_offset, directory.dll_name, f"export DLL name {_short(directory.dll_name)}")
        if directory.address_table is not None:
            place(directory.address_table, f"uint32_t[{directory.number_of_functions}]",
                  f"export address table [{directory.number_of_functions}]")
        if directory.name_table is not None and directory.number_of_names:
            place(directory.name_table, f"uint32_t[{directory.number_of_names}]",
                  f"export name pointer table [{directory.number_of_names}]")
            place(directory.ordinal_table, f"uint16_t[{directory.number_of_names}]",
                  f"export ordinal table [{directory.number_of_names}]")
        if directory.skipped_names:
            summary.warnings.append(f"export directory: at least {directory.skipped_names} names not typed: "
                                    "their string is unreadable or their ordinal index is out of range")
        for export in directory.exports:
            string(export.name_offset, export.name, f"export name {_short(export.name)}")
            string(export.forwarder_offset, export.forwarder, f"forwarder {_short(export.forwarder)}")
            if export.name and export.forwarder is None and export.rva:
                code_symbol(export.rva, export.name)

    def imports() -> None:
        descriptors = pe.parse_imports(source, image, mapped=mapped)
        if not descriptors:
            return
        count = len(descriptors) + 1
        place(descriptors[0].offset, f"struct IMAGE_IMPORT_DESCRIPTOR[{count}]", f"IMAGE_IMPORT_DESCRIPTOR[{count}]")
        for descriptor in descriptors:
            string(descriptor.name_offset, descriptor.dll_name, f"import DLL name {_short(descriptor.dll_name)}")
            _type_thunks(descriptor.thunks, descriptor.original_first_thunk, descriptor.first_thunk,
                         descriptor.dll_name)

    def _type_thunks(thunks, lookup_rva: int, iat_rva: int, dll: Optional[str]) -> None:
        if not thunks:
            return
        terminated = _terminated(thunks)
        if _capped(thunks):
            summary.warnings.append(f"imports of {_short(dll)}: at least {len(thunks)} entries; only the first "
                                    f"{len(thunks)} are typed")
        length = len(thunks) + 1 if terminated else len(thunks)
        for table_rva, label in ((lookup_rva, "import lookup table"), (iat_rva, "import address table")):
            offset = image.rva_to_offset(table_rva, mapped=mapped) if table_rva else None
            place(offset, _thunk_array(bits, len(thunks), terminated), f"{label} of {_short(dll)} [{length}]")
        for thunk in thunks:
            if thunk.hint_name_offset is not None and thunk.name is not None:
                place(thunk.hint_name_offset, "uint16_t", f"hint of {_short(thunk.name)}")
                string(thunk.hint_name_offset + 2, thunk.name, f"import name {_short(thunk.name)}")
            name = thunk.name or (f"Ordinal_{_module_base(dll)}_{thunk.ordinal}" if thunk.ordinal is not None
                                  else None)
            if name is not None and thunk.slot_offset is not None:
                new_symbols.append((address + thunk.slot_offset, "import", f"{_module_base(dll)}!{name}"))

    def delay() -> None:
        descriptors = pe.parse_delay_imports(source, image, mapped=mapped)
        if _capped(descriptors):
            summary.warnings.append(f"delay-load directory: at least {len(descriptors)} descriptors; only the first "
                                    f"{len(descriptors)} are typed")
        if not descriptors:
            return
        count = len(descriptors) + 1 if _terminated(descriptors) else len(descriptors)
        place(descriptors[0].offset, f"struct IMAGE_DELAYLOAD_DESCRIPTOR[{count}]",
              f"IMAGE_DELAYLOAD_DESCRIPTOR[{count}]")
        for descriptor in descriptors:
            string(descriptor.name_offset, descriptor.dll_name,
                   f"delay-load DLL name {_short(descriptor.dll_name)}")
            _type_thunks(descriptor.thunks, descriptor.int_rva, descriptor.iat_rva, descriptor.dll_name)

    def tls() -> None:
        directory = pe.parse_tls(source, image, mapped=mapped)
        if directory is None:
            return
        place(directory.offset, f"struct IMAGE_TLS_DIRECTORY{bits}", f"IMAGE_TLS_DIRECTORY{bits}")
        if _capped(directory.callbacks):
            summary.warnings.append(f"TLS directory: at least {len(directory.callbacks)} callbacks; only the first "
                                    f"{len(directory.callbacks)} are typed")
        if directory.callbacks_offset is not None:
            slots = len(directory.callbacks) + (1 if _terminated(directory.callbacks) else 0)
            if slots:
                place(directory.callbacks_offset, f"uint{bits}_t[{slots}]",
                      f"TLS callbacks [{len(directory.callbacks)}]")
        for index, callback in enumerate(directory.callbacks):
            rva = image.va_to_rva(callback)
            if rva is not None:
                code_symbol(rva, f"TlsCallback_{index}")

    def load_config() -> None:
        config = pe.parse_load_config(source, image, mapped=mapped)
        if config is None:
            return
        name, text = headers.truncated_definition(f"IMAGE_LOAD_CONFIG_DIRECTORY{bits}", config.size)
        if text is not None:
            extra_types.append(text)
            bases.append(f"IMAGE_LOAD_CONFIG_DIRECTORY{bits}")
        place(config.offset, f"struct {name}", f"{name} (Size {config.size:#x})")
        for table, count, label in (("GuardCFFunctionTable", "GuardCFFunctionCount", "CFG function table"),
                                    ("GuardAddressTakenIatEntryTable", "GuardAddressTakenIatEntryCount",
                                     "CFG address-taken IAT table"),
                                    ("GuardLongJumpTargetTable", "GuardLongJumpTargetCount", "CFG longjmp targets"),
                                    ("GuardEHContinuationTable", "GuardEHContinuationCount", "EH continuation targets"),
                                    ("SEHandlerTable", "SEHandlerCount", "SafeSEH handler table")):
            va, number = config.get(table), config.get(count)
            if not va or not number or number > 0x100000:
                continue
            rva = image.va_to_rva(va)
            offset = None if rva is None else image.rva_to_offset(rva, mapped=mapped)
            # the Guard* tables hold an RVA plus (GuardFlags >> 28) metadata bytes per entry; SafeSEH plain RVAs
            extra = ((config.get("GuardFlags") or 0) >> 28) & 0xF if table.startswith("Guard") else 0
            stride = 4 + extra
            length = number * stride
            # the count comes from the file: type the table only when all of it lies in one stretch of the input
            end = None if rva is None else image.rva_to_offset(rva + length - 1, mapped=mapped)
            if offset is None or end != offset + length - 1 or (mapped and rva + length > image.size_of_image) \
                    or not source.has(offset, length):
                summary.warnings.append(f"{label} not typed: its {number} entries are not all in the "
                                        f"{'image' if mapped else 'file'}")
                continue
            place(offset, f"uint32_t[{number}]" if stride == 4 else f"uint8_t[{length}]", f"{label} [{number}]")

    def debug() -> None:
        entries = pe.parse_debug(source, image, mapped=mapped)
        if not entries:
            return
        if _capped(entries):
            summary.warnings.append(f"debug directory: at least {len(entries)} entries; only the first "
                                    f"{len(entries)} are typed")
        place(entries[0].offset, f"struct IMAGE_DEBUG_DIRECTORY[{len(entries)}]",
              f"IMAGE_DEBUG_DIRECTORY[{len(entries)}]")
        for entry in entries:
            if entry.codeview is not None:
                name, text = headers.truncated_definition("CV_INFO_PDB70", 0x18)
                if text is not None and text not in extra_types:  # several CodeView entries share one definition
                    extra_types.append(text)
                    bases.append("CV_INFO_PDB70")
                place(entry.codeview.offset, f"struct {name}", "CodeView RSDS record")
                string(entry.codeview.offset + 0x18, entry.codeview.pdb_name,
                       f"PDB path {_short(entry.codeview.pdb_name)}")
                summary.pdb = f"{entry.codeview.pdb_name} {entry.codeview.guid} age {entry.codeview.age}"

    def exceptions() -> None:
        table = pe.parse_exceptions(source, image, mapped=mapped)
        if table is None:
            rva, size = image.directory(pe.DIRECTORY_EXCEPTION)
            if rva and size and image.machine not in pe.EXCEPTION_ENTRY_SIZES:
                summary.warnings.append(f"exception directory: machine {image.machine:#x} entries not typed "
                                        f"({size:#x} bytes)")
            return
        if table.count:
            if table.truncated or table.declared > table.count:
                summary.warnings.append(f"exception directory: declares {table.declared} entries; only the first "
                                        f"{table.count} are typed" + ("" if table.truncated else
                                                                      " (the rest are not readable)"))
            entry = "IMAGE_RUNTIME_FUNCTION_ENTRY" if table.entry_size == 12 else "IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY"
            place(table.offset, f"struct {entry}[{table.count}]", f"{entry}[{table.count}]")

    def relocations() -> None:
        blocks = pe.parse_relocations(source, image, mapped=mapped)
        if _capped(blocks):
            summary.warnings.append(f"base relocations: at least {len(blocks)} blocks; only the first "
                                    f"{len(blocks)} are typed")
        for block in blocks:
            place(block.offset, "struct IMAGE_BASE_RELOCATION", f"IMAGE_BASE_RELOCATION page {block.page_rva:#x}")
            if block.entry_count:
                place(block.offset + 8, f"struct IMAGE_BASE_RELOCATION_ENTRY[{block.entry_count}]",
                      f"relocation entries [{block.entry_count}]")

    def resources() -> None:
        tree = pe.parse_resources(source, image, mapped=mapped)
        if tree is None:
            return
        if tree.skipped:
            summary.warnings.append(f"resource directory: at least {tree.skipped} entries not typed: they are "
                                    f"unreadable or nested deeper than {pe.MAX_RESOURCE_DEPTH} levels")
        for offset, count in tree.directories:
            place(offset, "struct IMAGE_RESOURCE_DIRECTORY", "IMAGE_RESOURCE_DIRECTORY")
            if count:
                place(offset + 16, f"struct IMAGE_RESOURCE_DIRECTORY_ENTRY[{count}]",
                      f"IMAGE_RESOURCE_DIRECTORY_ENTRY[{count}]")
        for offset, length, text in tree.strings:
            place(offset, "uint16_t", f"length of resource name {_short(text)}")
            if length:
                place(offset + 2, f"wchar16[{length}]", f"resource name {_short(text)}")
        for data in tree.data:
            place(data.offset, "struct IMAGE_RESOURCE_DATA_ENTRY",
                  "IMAGE_RESOURCE_DATA_ENTRY " + "/".join(_short(str(p)) for p in data.path))

    def bound() -> None:
        entries = pe.parse_bound_imports(source, image, mapped=mapped)
        if _capped(entries):
            summary.warnings.append(f"bound imports: at least {len(entries)} descriptors; only the first "
                                    f"{len(entries)} are typed")
        for entry in entries:
            place(entry.offset, "struct IMAGE_BOUND_IMPORT_DESCRIPTOR", f"bound import {_short(entry.module)}")
            if entry.forwarder_refs:
                place(entry.offset + 8, f"struct IMAGE_BOUND_FORWARDER_REF[{entry.forwarder_refs}]",
                      f"bound forwarders of {_short(entry.module or '?')} [{entry.forwarder_refs}]")

    def clr() -> None:
        header = pe.parse_clr(source, image, mapped=mapped)
        if header is not None:
            place(header.offset, "struct IMAGE_COR20_HEADER", "IMAGE_COR20_HEADER")

    def certificates() -> None:
        if mapped and image.directory(pe.DIRECTORY_SECURITY)[0]:
            summary.warnings.append("certificate table not typed: its directory holds a file offset, and this is "
                                    "a memory image")
            return
        found = pe.parse_certificates(source, image, mapped=mapped)
        if _capped(found):
            summary.warnings.append(f"certificate table: at least {len(found)} certificates; only the first "
                                    f"{len(found)} are typed")
        for certificate in found:
            place(certificate.offset, "struct WIN_CERTIFICATE", f"WIN_CERTIFICATE ({certificate.length:#x} bytes)")

    for what, action in (("export directory", exports), ("import descriptors", imports),
                         ("delay-load descriptors", delay), ("TLS directory", tls),
                         ("load configuration", load_config), ("debug directory", debug),
                         ("exception directory", exceptions), ("base relocations", relocations),
                         ("resource directory", resources), ("bound imports", bound), ("CLR header", clr),
                         ("certificate table", certificates)):
        attempt(what, action)

    needed = sorted({word for _a, text, _l in placements for word in text.replace("[", " ").split()
                     if word in headers.DEFINITIONS} | set(bases))
    total = len(placements) + (len(new_symbols) if symbols else 0)
    parsed: Dict[str, object] = {}  # declarator -> type: the same text is parsed once (failures are not cached)
    with _undo_group(bv):
        import_types(bv, needed, bitness=bits, build=build)
        if extra_types:
            try:
                result = bv.parse_types_from_string("\n\n".join(extra_types))
                _define(bv, [(str(n), t) for n, t in result.types.items()])
            except Exception as exc:  # the placements that need these types fail one by one below
                summary.warnings.append(f"truncated header types not defined: {exc}")
        for index, (where, text, label) in enumerate(placements):
            if index % _PE_POLL == 0:
                if cancelled():
                    summary.cancelled = True
                    break
                progress(index, total)
            try:
                declarator = _declarator(text)
                if declarator not in parsed:
                    parsed[declarator], _ = bv.parse_type_string(declarator)
                bv.define_user_data_var(where, parsed[declarator])
                summary.defined.append(f"{where:#x} {label}")
            except Exception as exc:  # one placement must not stop the rest
                summary.warnings.append(f"{where:#x} {label} not typed: {exc}")
        if symbols and not summary.cancelled:
            _define_symbols(bv, new_symbols, summary, cancelled, progress, len(placements), total)
    return summary


def _define_symbols(bv, new_symbols: Sequence[Tuple[int, str, str]], summary: PeSummary,
                    cancelled: Callable[[], bool] = lambda: False,
                    progress: Callable[[int, int], None] = lambda done, total: None, done: int = 0,
                    total: int = 0) -> None:
    getter = getattr(bv, "get_symbol_at", None)
    for index, (where, kind, name) in enumerate(new_symbols):
        if index % _PE_POLL == 0:
            if cancelled():
                summary.cancelled = True
                break
            progress(done + index, total)
        if callable(getter) and getter(where) is not None:
            continue
        if kind == "import":
            module, _, short = name.partition("!")
            sym = bn.Symbol(bn.SymbolType.ImportAddressSymbol, where, short, f"{module}!{short}")
        else:
            sym = bn.Symbol(bn.SymbolType.FunctionSymbol, where, name)
        try:
            bv.define_user_symbol(sym)
            summary.symbols.append(f"{where:#x} {kind} {name}")
        except Exception as exc:
            summary.warnings.append(f"{where:#x} symbol {name} not defined: {exc}")
