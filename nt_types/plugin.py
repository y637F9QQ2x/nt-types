"""Plugin registration (commands, settings) and the command implementations."""

from __future__ import annotations

import functools
import json
import traceback
from dataclasses import dataclass
from typing import Callable, List, Optional, Sequence, Tuple

import binaryninja as bn

from . import bn_adapter as adapter
from .core import builds, headers, prototypes
from .core.errors import ParseError
from .core.layout import TypeTable
from .core.report import escape_markdown, layout_markdown, layout_text, summary_markdown

__all__ = [
    "AccessTask",
    "COMMANDS",
    "ImportTask",
    "MENU",
    "Options",
    "PeHeaderTask",
    "PrototypeTask",
    "RemovalTask",
    "SETTINGS",
    "SETTINGS_GROUP",
    "register",
]

MENU = "NT Types"
SETTINGS_GROUP = "nt_types"
_REGISTERED = False

SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("bitness", {
        "title": "Structure bitness",
        "type": "string",
        "default": "auto",
        "enum": ["auto", "32", "64", "both"],
        "enumDescriptions": [
            "Match the view's address size", "32-bit structures (PEB32, TEB32, ...)",
            "64-bit structures (PEB64, TEB64, ...)", "Both sets (for WoW64 code)"],
        "description": "Which structure set 'Define Native Types' defines.",
    }),
    ("replaceUserTypes", {
        "title": "Replace existing user types",
        "type": "boolean",
        "default": False,
        "description": ("Replace user types that have the same name as a bundled structure. Types this plugin "
                        "defined earlier and automatic types are always replaced."),
    }),
    ("defineAliases", {
        "title": "Define PEB/TEB aliases",
        "type": "boolean",
        "default": True,
        "description": ("Also define PEB, TEB, PPEB, PTEB, CONTEXT, KPCR, ... as aliases of the structures of the "
                        "view's bitness (PEB = PEB64 in a 64-bit view). Names the view or platform already has are "
                        "left alone."),
    }),
    ("overwritePrototypes", {
        "title": "Overwrite existing function types",
        "type": "boolean",
        "default": False,
        "description": ("'Apply ntdll Prototypes' also types functions that have a user type, and imports and "
                        "globals holding GetProcAddress results that already have a function pointer type (for "
                        "example from a type library). Variables are controlled by 'Overwrite typed variables'."),
    }),
    ("overwriteVariables", {
        "title": "Overwrite typed variables",
        "type": "boolean",
        "default": False,
        "description": ("'Annotate PEB/TEB Accesses' (and 'Apply ntdll Prototypes', for the variables that "
                        "receive GetProcAddress/LdrGetProcedureAddress results) also retypes variables that you "
                        "already typed. Off: such variables are kept and counted in the report."),
    }),
    ("typeVariables", {
        "title": "Type PEB/TEB pointer variables",
        "type": "boolean",
        "default": True,
        "description": ("Give the variable that receives a pointer load from the TEB or KPCR (fs:[30h], gs:[60h], "
                        "the TEB self pointer, gs:[188h] in drivers, ...) the matching pointer type."),
    }),
    ("addComments", {
        "title": "Comment FS/GS accesses",
        "type": "boolean",
        "default": True,
        "description": "Comment every FS/GS access with what it does (read, write, ...) and the member it touches.",
    }),
    ("addTags", {
        "title": "Tag FS/GS accesses",
        "type": "boolean",
        "default": True,
        "description": ("Also tag every FS/GS access and direct system call, so that the Tags sidebar lists them "
                        "and you can click through."),
    }),
    ("imageMode", {
        "title": "Image mode",
        "type": "string",
        "default": "auto",
        "enum": ["auto", "user", "kernel", "none"],
        "enumDescriptions": [
            ("Detect from the PE headers: kernel mode for drivers (a kernel import, or native subsystem without an "
             "ntdll.dll import), no TEB for EFI and boot applications and for ELF and Mach-O views, else user "
             "mode"),
            "User mode: FS/GS point at the TEB", "Kernel mode: FS/GS point at the KPCR",
            "FS/GS point at neither (EFI, boot applications): no annotation"],
        "description": ("What FS (x86) and GS (x64) point at, for 'Annotate PEB/TEB Accesses', and where "
                        "'Define KUSER_SHARED_DATA' places the structure."),
    }),
    ("createPeSymbols", {
        "title": "Create symbols from PE headers",
        "type": "boolean",
        "default": True,
        "description": ("'Apply PE Header Types at Address' names import address table slots and exports, so that "
                        "'Apply ntdll Prototypes' finds them in raw and mapped dumps. Existing symbols are kept."),
    }),
    ("syscallTable", {
        "title": "System call numbering",
        "type": "string",
        "default": "none",
        "enum": ["none", "24h2"],
        "enumDescriptions": [
            "Comment direct system calls with their service number only",
            "Also name them with the service numbers of Windows 11 24H2 (other builds number differently)"],
        "description": "How 'Apply ntdll Prototypes' names the service numbers of direct system-call stubs.",
    }),
    ("windowsBuild", {
        "title": "Windows build",
        "type": "string",
        "default": builds.DEFAULT_BUILD,
        "enum": list(builds.BUILD_KEYS),
        "enumDescriptions": [f"{b.label} ({b.version})" for b in builds.BUILDS],
        "description": ("The Windows build whose layouts the PEB, TEB, loader, process-parameter, KPCR and "
                        "KUSER_SHARED_DATA structures follow (members near their end moved between releases). "
                        "Used when types are defined and FS/GS accesses are named; an access to a member that "
                        "another of these builds lays out differently is marked in its comment."),
    }),
    ("showReport", {
        "title": "Show reports",
        "type": "boolean",
        "default": True,
        "description": "Show a report (or, for one-line results, a message) after each command.",
        "ignore": ["SettingsProjectScope", "SettingsResourceScope"],
    }),
)
_DEFAULTS = {name: props["default"] for name, props in SETTINGS}


def _key(name: str) -> str:
    return f"{SETTINGS_GROUP}.{name}"


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, MENU)
    for name, props in SETTINGS:
        if settings.register_setting(_key(name), json.dumps(props)) is False and not settings.contains(_key(name)):
            adapter.log("warn", f"setting {_key(name)} could not be registered; its default is used")


@dataclass(frozen=True)
class Options:
    bitness: str
    replace_user_types: bool
    overwrite_prototypes: bool
    type_variables: bool
    comments: bool
    image_mode: str
    show_report: bool
    overwrite_variables: bool = False
    tags: bool = True
    define_aliases: bool = True
    pe_symbols: bool = True
    syscall_table: str = "none"
    windows_build: str = builds.DEFAULT_BUILD

    @classmethod
    def from_settings(cls, bv=None) -> "Options":
        settings = bn.Settings()

        def read(name: str, getter: str):
            # An unregistered key would make Binary Ninja return a type default (False, ""), not ours.
            try:
                if not settings.contains(_key(name)):
                    return _DEFAULTS[name]
                return getattr(settings, getter)(_key(name), bv)
            except Exception:  # API difference: fall back to the default
                return _DEFAULTS[name]

        def choice(name: str) -> str:
            value = str(read(name, "get_string") or "").strip().lower()
            allowed = dict(SETTINGS)[name]["enum"]
            return value if value in allowed else _DEFAULTS[name]

        return cls(
            bitness=choice("bitness"),
            replace_user_types=bool(read("replaceUserTypes", "get_bool")),
            overwrite_prototypes=bool(read("overwritePrototypes", "get_bool")),
            type_variables=bool(read("typeVariables", "get_bool")),
            comments=bool(read("addComments", "get_bool")),
            image_mode=choice("imageMode"),
            show_report=bool(read("showReport", "get_bool")),
            overwrite_variables=bool(read("overwriteVariables", "get_bool")),
            tags=bool(read("addTags", "get_bool")),
            define_aliases=bool(read("defineAliases", "get_bool")),
            pe_symbols=bool(read("createPeSymbols", "get_bool")),
            syscall_table=choice("syscallTable"),
            windows_build=choice("windowsBuild"),
        )


def _bitnesses(bv, setting: str) -> List[int]:
    if setting == "both":
        return [32, 64]
    if setting in ("32", "64"):
        return [int(setting)]
    return [adapter.view_bitness(bv) or 64]


def _segment_mode(bv, options: Options) -> Optional[str]:
    """``"user"`` (TEB), ``"kernel"`` (KPCR) or ``None`` (FS/GS point at neither)."""
    if options.image_mode in ("user", "kernel"):
        return options.image_mode
    if options.image_mode == "none":
        return None
    kind = adapter.image_kind(bv)
    return {"user": "user", "kernel": "kernel"}.get(kind)


def _kernel_mode(bv, options: Options) -> bool:
    return _segment_mode(bv, options) == "kernel"


def _view_title(bv) -> str:
    name = str(getattr(getattr(bv, "file", None), "filename", "") or "view")
    return name.replace("\\", "/").rsplit("/", 1)[-1]


def _layout_note(options: Options) -> str:
    info = builds.build(options.windows_build)
    return (f"Layouts: {info.label} ({info.version}), set in NT Types > Windows build "
            "(nt_types.windowsBuild).")


def _report(bv, options: Optional[Options], title: str, markdown: str) -> None:
    if options is None or options.show_report:
        adapter.show_report(bv, title, markdown, markdown)


def _tell(options: Options, text: str, *, error: bool = False, background: bool = False) -> None:
    """A one-line result as a message box (when the UI runs and reports are on)."""
    if not adapter.ui_enabled() or not (options.show_report or error):
        return
    if background:
        adapter.run_on_main_thread(lambda: adapter.show_message(MENU, text, error=error))
    else:
        adapter.show_message(MENU, text, error=error)


def _task_failed(what: str) -> None:
    detail = traceback.format_exc()
    adapter.log("error", f"{what} failed:\n{detail}")
    lines = [line for line in detail.strip().splitlines() if line.strip()]
    first = lines[-1] if lines else "unknown error"
    if adapter.ui_enabled():
        adapter.run_on_main_thread(lambda: adapter.show_message(
            MENU, f"{what} failed: {first}\nSee the log for details.", error=True))


# --------------------------------------------------------------------------- background tasks


class ImportTask(bn.BackgroundTaskThread):
    """Define the bundled structures of the configured bitness in a view."""

    def __init__(self, bv, options: Optional[Options] = None) -> None:
        super().__init__(f"{MENU}: defining native types", True)
        self.bv = bv
        self.options = options or Options.from_settings(bv)
        self.summary: Optional[adapter.ImportSummary] = None

    def _stopped(self, what: str, summary: Optional[adapter.ImportSummary] = None) -> None:
        defined = len(summary.defined) if summary is not None else 0
        text = f"Define Native Types was cancelled {what}: {defined} types defined, no aliases."
        adapter.log("info", text)
        _tell(self.options, text, background=True)

    def run(self) -> None:
        try:
            bits = _bitnesses(self.bv, self.options.bitness)
            roots = [headers.type_name(name, b) for b in bits for name in headers.HEADER_NAMES]
            self.progress = f"{MENU}: reading the PE headers"
            if _kernel_mode(self.bv, self.options):
                roots += [f"KPCR{b}" for b in bits]
            if self.cancelled:
                self._stopped("before any type was defined")
                return
            with adapter.undo_group(self.bv):  # one undo step for the types and their aliases
                self.progress = f"{MENU}: defining {len(roots)} structures and the types they use"
                summary = adapter.import_types(self.bv, roots, replace_user_types=self.options.replace_user_types,
                                               bitness=bits[-1], build=self.options.windows_build)
                self.summary = summary
                if self.cancelled:  # the types are in; skip the aliases and the report
                    self._stopped("after the structures were defined", summary)
                    return
                if self.options.define_aliases:
                    self.progress = f"{MENU}: defining aliases"
                    native = adapter.view_bitness(self.bv) or bits[-1]
                    summary.aliases = adapter.define_aliases(self.bv, native)
            self.summary = summary
            for warning in summary.warnings:
                adapter.log("warn", warning)
            adapter.log("info", f"defined {len(summary.defined)} types and {len(summary.aliases)} aliases; kept "
                                f"{len(summary.kept)} existing user types")
            notes = [_layout_note(self.options)]
            if summary.kept:
                notes.append("Kept types are user types with the same name; set nt_types.replaceUserTypes to replace "
                             "them.")
            text = summary_markdown(
                f"{MENU}: native types in {_view_title(self.bv)}",
                [("Types defined", len(summary.defined)), ("Aliases defined", len(summary.aliases)),
                 ("Existing user types kept", len(summary.kept)), ("Warnings", len(summary.warnings))],
                [f"defined {n}" for n in summary.defined] + [f"alias {n}" for n in summary.aliases]
                + [f"kept {n}" for n in summary.kept] + summary.warnings, notes=notes)
            _report(self.bv, self.options, f"{MENU}: types", text)
        except Exception:
            _task_failed("Define Native Types")


_NOTHING_FOUND = ("No function or import with the name of a bundled ntdll export (Nt*, Zw*, Rtl*, Ldr*, Dbg*, Etw*, "
                  "Tp*, Csr*, Ki*, ...) was found, no GetProcAddress call with a constant export name and no direct "
                  "system call. Imports by ordinal and renamed wrappers are not matched by name: use 'Apply "
                  "Prototype at Address...' for them. In a raw or mapped dump, run 'Apply PE Header Types at "
                  "Address...' first to create the import symbols.")


#: Detail lines shown in a prototype report (the rest are counted there and logged in full).
_MAX_REPORT_DETAILS = 200
#: Detail-line text that marks a problem: a refusal, a kept type, an error or a result left untyped.
_PROBLEM_MARKERS = (": skipped (", ": kept", ": error:", "not typed")


def _problems_first(details: Sequence[str]) -> List[str]:
    """``details`` with refusals, kept types, errors and untyped results first (each group in its own order)."""
    problems = [line for line in details if any(marker in line for marker in _PROBLEM_MARKERS)]
    routine = [line for line in details if not any(marker in line for marker in _PROBLEM_MARKERS)]
    return problems + routine


class PrototypeTask(bn.BackgroundTaskThread):
    """Apply ntdll prototypes to every matching function and import of a view."""

    def __init__(self, bv, options: Optional[Options] = None) -> None:
        super().__init__(f"{MENU}: applying prototypes", True)
        self.bv = bv
        self.options = options or Options.from_settings(bv)
        self.summary: Optional[adapter.PrototypeSummary] = None
        self.resolved: Optional[adapter.ResolvedPointerSummary] = None

    def _progress(self, what: str) -> Callable[[int, int], None]:
        def report(done: int, total: int) -> None:
            self.progress = f"{MENU}: {what} {done}/{total}" if total > 0 else f"{MENU}: {what} {done}"
        return report

    def run(self) -> None:
        try:
            bitness = adapter.view_bitness(self.bv) or 64

            def stop() -> bool:
                return bool(self.cancelled)

            with adapter.undo_group(self.bv):  # one undo step for the whole command
                targets = adapter.collect_prototype_targets(self.bv, cancelled=stop,
                                                            progress=self._progress("looking at functions"))
                summary = adapter.apply_prototypes(self.bv, targets, bitness,
                                                   overwrite=self.options.overwrite_prototypes,
                                                   build=self.options.windows_build, cancelled=stop,
                                                   progress=self._progress("typing functions and imports"))
                self.summary = summary
                resolved = adapter.type_resolved_pointers(
                    self.bv, list(getattr(self.bv, "functions", None) or []), bitness,
                    syscall_table=self.options.syscall_table, tags=self.options.tags,
                    overwrite_variables=self.options.overwrite_variables,
                    overwrite_prototypes=self.options.overwrite_prototypes, build=self.options.windows_build,
                    cancelled=stop, progress=self._progress("system calls and resolved pointers"))
            self.resolved = resolved
            cancelled = bool(self.cancelled) or summary.cancelled or resolved.cancelled
            up_to_date = summary.up_to_date + resolved.up_to_date
            kept = summary.kept + resolved.kept
            adapter.log("info", f"typed {summary.functions} functions and {summary.imports} imports; "
                                f"{up_to_date} already up to date; kept {kept} existing types; "
                                f"{resolved.typed + resolved.globals} resolved pointers; {resolved.stubs} direct "
                                f"system calls; {summary.errors} errors" + ("; cancelled" if cancelled else ""))
            notes = []
            if cancelled:
                notes.append(f"Cancelled after {len(targets)} named targets were found, {summary.functions} "
                             f"functions and {summary.imports} imports typed and {resolved.stubs} direct system "
                             "calls commented; the counts cover only what was done before.")
            elif not targets and not resolved.calls and not resolved.stubs:
                notes.append(_NOTHING_FOUND)
            if kept:
                notes.append("Kept targets already had a type (listed below); set nt_types.overwritePrototypes "
                             "(functions, imports, globals) or nt_types.overwriteVariables (variables) to replace "
                             "them.")
            if resolved.ntdll:
                notes.append("This is ntdll.dll: its system-call stubs are its own exports, so they are not "
                             "reported as direct system calls.")
            if summary.replaced_platform_types:
                notes.append("Some platform types were smaller than the bundled ones and were replaced: "
                             + "; ".join(summary.replaced_platform_types) + ".")
            if resolved.nonconstant_names or resolved.ordinal_names:
                notes.append("Some GetProcAddress/LdrGetProcedureAddress calls name the export with a value that "
                             "is not a constant string (a stack string, a computed or decrypted name) or by "
                             "ordinal, so they are not typed here (listed below); API Typer or 'Apply Prototype at "
                             "Address...' can type such results.")
            if self.options.syscall_table == "24h2" and self.options.windows_build != builds.DEFAULT_BUILD \
                    and resolved.named_stubs:
                notes.append(f"{resolved.named_stubs} direct system calls are named with Windows 11 24H2 service "
                             "numbers (nt_types.syscallTable), but nt_types.windowsBuild is "
                             f"{builds.build(self.options.windows_build).label}: service numbers differ between "
                             "builds, so these names may be wrong for that build.")
            counts = [("Functions typed", summary.functions), ("Imports typed", summary.imports),
                      ("Already up to date", up_to_date), ("Existing types kept", kept),
                      ("Skipped", summary.skipped),
                      ("GetProcAddress/LdrGetProcedureAddress results typed", resolved.typed + resolved.globals),
                      ("Direct system calls", resolved.stubs), ("Errors", summary.errors),
                      ("Support types defined", len(summary.support_types))]
            for label, value in (("Resolver calls with a non-constant name", resolved.nonconstant_names),
                                 ("Resolver calls by ordinal", resolved.ordinal_names),
                                 ("Resolver calls for an export without a bundled prototype",
                                  resolved.unknown_exports)):
                if value:
                    counts.append((label, value))
            details = _problems_first(summary.details + summary.kept_details + resolved.details
                                      + resolved.kept_details + resolved.unresolved_details)
            if len(details) > _MAX_REPORT_DETAILS:  # the report shows the first lines: the log keeps them all
                adapter.log("info", f"Apply ntdll Prototypes, all {len(details)} details:\n" + "\n".join(details))
                notes.append(f"The report lists the first {_MAX_REPORT_DETAILS} of {len(details)} details, problems "
                             "first; the log has all of them.")
            text = summary_markdown(
                f"{MENU}: prototypes in {_view_title(self.bv)}" + (" (cancelled)" if cancelled else ""),
                counts, details, max_details=_MAX_REPORT_DETAILS, notes=notes)
            _report(self.bv, self.options, f"{MENU}: prototypes", text)
        except Exception:
            _task_failed("Apply ntdll Prototypes")


#: Access lines written to the log by one AccessTask run (the rest are counted).
_MAX_LOGGED_ACCESSES = 500


class AccessTask(bn.BackgroundTaskThread):
    """Annotate FS/GS (TEB or KPCR) accesses in some or all functions of a view."""

    def __init__(self, bv, functions: Sequence[object], title: str, options: Optional[Options] = None) -> None:
        super().__init__(f"{MENU}: scanning for FS/GS accesses", True)
        self.bv = bv
        self.functions = list(functions)
        self.title = title
        self.options = options or Options.from_settings(bv)
        self.summary: Optional[adapter.AccessSummary] = None

    def _progress(self, done: int, total: int) -> None:
        self.progress = f"{MENU}: FS/GS accesses {done}/{total} functions"

    def run(self) -> None:
        try:
            mode = _segment_mode(self.bv, self.options)
            if mode is None:
                text = ("FS/GS do not point at a TEB or KPCR in this image (an EFI or boot application, an ELF or "
                        "Mach-O image, or nt_types.imageMode is 'none'), so nothing was annotated. Set NT Types > "
                        "Image mode to 'user' or 'kernel' to override.")
                adapter.log("warn", text)
                _tell(self.options, text, background=True)  # a one-line result: a message, not a report too
                return
            summary = adapter.annotate_accesses(
                self.bv, self.functions, comments=self.options.comments, type_variables=self.options.type_variables,
                overwrite=self.options.overwrite_variables, tags=self.options.tags, mode=mode,
                build=self.options.windows_build, cancelled=lambda: bool(self.cancelled), progress=self._progress)
            self.summary = summary
            structure = "TEB" if mode == "user" else "KPCR"
            adapter.log("info", f"{self.title}: {summary.found} {structure} accesses ({summary.pointers} pointer "
                                f"loads) in {summary.functions} functions; {summary.typed} variables typed")
            if summary.details:  # bounded: a large SEH-heavy binary has hundreds of thousands of accesses
                shown = summary.details[:_MAX_LOGGED_ACCESSES]
                more = len(summary.details) - len(shown)
                adapter.log("info", "FS/GS accesses:\n" + "\n".join(shown)
                            + (f"\n... {more} more" if more else ""))
            notes = [f"FS/GS point at the {structure} ({'user' if mode == 'user' else 'kernel'} mode).",
                     _layout_note(self.options)]
            if summary.build_dependent:
                label = builds.build(summary.build).label
                notes.append(f"{summary.build_dependent} accesses touch members that other Windows builds lay out "
                             f"differently; they are named after the {label} layout and their comments end with "
                             f"[{label} layout]. If the code targets another build, set NT Types > Windows build.")
            if summary.cancelled:
                notes.append(f"Cancelled after {summary.functions + summary.skipped_other_arch} of {summary.total} "
                             "functions; the counts cover only those.")
            if summary.found == 0 and summary.functions:
                notes.append("No FS/GS access was found.")
            if summary.skipped_other_arch:
                notes.append(f"{summary.skipped_other_arch} functions are not x86/x64 code and were skipped.")
            if summary.kept:
                notes.append("Variables you typed were kept; set nt_types.overwriteVariables to retype them.")
            title = f"{MENU}: {self.title}" + (" (cancelled)" if summary.cancelled else "")
            text = summary_markdown(
                title,
                [("Functions scanned", summary.functions), (f"{structure} accesses", summary.found),
                 ("Pointer loads", summary.pointers), ("Variables typed", summary.typed),
                 ("Variables already typed", summary.up_to_date), ("User variables kept", summary.kept),
                 ("Build-dependent members", summary.build_dependent), ("Comments", summary.commented),
                 ("Tags", summary.tagged), ("Errors", summary.errors)],
                summary.details, notes=notes)
            _report(self.bv, self.options, f"{MENU}: FS/GS accesses", text)
        except Exception:
            _task_failed("Annotate PEB/TEB Accesses")


# --------------------------------------------------------------------------- commands


def _safe(action: Callable) -> Callable:
    @functools.wraps(action)
    def wrapper(*args):
        try:
            return action(*args)
        except Exception as exc:
            adapter.log("error", f"{action.__name__} failed: {exc}\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, str(exc), error=True)
            return None
    return wrapper


def _safe_check(check: Callable) -> Callable:
    @functools.wraps(check)
    def wrapper(*args) -> bool:
        try:
            return bool(check(*args))
        except Exception:
            return False
    return wrapper


def import_native_types(bv) -> ImportTask:
    """Command: define the bundled structures (PEB, TEB, loader, KUSER_SHARED_DATA, PE headers)."""
    task = ImportTask(bv)
    task.start()
    return task


def apply_ntdll_prototypes(bv) -> PrototypeTask:
    """Command: type every function and import whose name has a bundled prototype."""
    task = PrototypeTask(bv)
    task.start()
    return task


def _current_name(bv, address: int) -> Optional[str]:
    func = bv.get_function_at(address)
    names = [str(getattr(func, "name", ""))] if func is not None else []
    sym = bv.get_symbol_at(address) if hasattr(bv, "get_symbol_at") else None
    if sym is not None:
        names.append(str(getattr(sym, "name", "")))
    for name in names:
        if prototypes.resolve(name):
            return prototypes.resolve(name)
    return None


def _exported_names(bitness: int) -> List[str]:
    """The bundled exports the ``bitness``-bit ntdll.dll has (as 'List Bundled Prototypes' shows them)."""
    return [name for name in prototypes.canonical_names() if prototypes.exported_in(name, bitness)]


def _pick_name(bv, address: int, bitness: int) -> Optional[str]:
    """The export to apply; ``None`` when the user cancels."""
    current = _current_name(bv, address)
    if current is not None and not prototypes.exported_in(current, bitness):
        current = None
    prompt = "ntdll export name (leave empty to " + (f"use {current})" if current else "pick from the list)")
    typed = adapter.ask_text(prompt, f"{MENU}: apply prototype")
    if typed is None:  # Cancel
        return None
    names = _exported_names(bitness)
    if not typed:
        if current:
            return current
        picked = adapter.ask_choice(f"Bundled ntdll exports ({bitness}-bit)", f"{MENU}: apply prototype", names)
        return None if picked is None else names[picked]
    canonical = prototypes.resolve(typed)
    if canonical is not None:
        # an export or Zw* alias keeps the name typed; decorated input (ntdll!NtClose, __imp_NtClose) is reduced
        return typed if typed in prototypes.PROTOTYPES or typed in prototypes.ALIAS_MAP else canonical
    matches = adapter.close_matches(typed, names)
    if not matches:
        raise ValueError(f"There is no bundled prototype named {typed}. Use 'List Bundled Prototypes' to see the "
                         "supported exports.")
    picked = adapter.ask_choice(f"There is no bundled prototype named {typed}. Did you mean:",
                                f"{MENU}: apply prototype", matches)
    return None if picked is None else matches[picked]


class CommandTask(bn.BackgroundTaskThread):
    """Run the work of a command whose questions were answered on the UI thread (type imports, define, apply).

    ``result`` is what ``action`` returned (``None`` until it finished or when
    it failed); a failure is logged and shown as an error message.
    """

    def __init__(self, title: str, what: str, action: Callable[[], object]) -> None:
        super().__init__(f"{MENU}: {title}", True)
        self.what = what
        self.action = action
        self.result: object = None

    def run(self) -> None:
        try:
            self.result = self.action()
        except Exception as exc:
            adapter.log("error", f"{self.what} failed: {exc}\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                message = str(exc)
                adapter.run_on_main_thread(lambda: adapter.show_message(MENU, message, error=True))


def apply_prototype_at_address(bv, address: int) -> Optional[CommandTask]:
    """Command: ask for an ntdll export name, then apply its prototype at ``address`` in a background task.

    The questions are asked here (on the UI thread); the type import and the
    typing run in the returned task, whose ``result`` is the description of
    what was applied.  ``None`` when the user cancels.
    """
    bitness = adapter.view_bitness(bv)
    if bitness is None:
        raise ValueError("the view has no 32- or 64-bit address size")
    name = _pick_name(bv, address, bitness)
    if not name:
        return None
    options = Options.from_settings(bv)

    def apply() -> str:
        text = adapter.apply_prototype_at(bv, address, name, bitness, build=options.windows_build)
        adapter.log("info", text)
        _tell(options, text[:1].upper() + text[1:] + ".", background=True)
        return text

    task = CommandTask("applying a prototype", "Apply Prototype at Address", apply)
    task.start()
    return task


def annotate_view(bv) -> AccessTask:
    """Command: annotate the FS/GS accesses of every function."""
    task = AccessTask(bv, list(getattr(bv, "functions", None) or []), f"FS/GS accesses in {_view_title(bv)}")
    task.start()
    return task


def annotate_function(bv, func) -> AccessTask:
    """Command: annotate the FS/GS accesses of one function."""
    task = AccessTask(bv, [func], f"FS/GS accesses in {getattr(func, 'name', 'function')}")
    task.start()
    return task


def _removal_text(summary: adapter.RemovalSummary, where: str) -> str:
    return (f"Removed {summary.comments} [nt-types] comment lines and {summary.tags} tags from "
            f"{summary.functions} functions in {where}. Variable types are left alone; use Undo for them.")


def _removed(bv, functions: Sequence[object], where: str) -> adapter.RemovalSummary:
    summary = adapter.remove_annotations(bv, functions)
    text = _removal_text(summary, where)
    adapter.log("info", text)
    _tell(Options.from_settings(bv), text)
    return summary


class RemovalTask(bn.BackgroundTaskThread):
    """Remove this plugin's comment lines and tags from every function of a view."""

    def __init__(self, bv, options: Optional[Options] = None) -> None:
        super().__init__(f"{MENU}: removing annotations", True)
        self.bv = bv
        self.options = options or Options.from_settings(bv)
        self.summary: Optional[adapter.RemovalSummary] = None

    def _progress(self, done: int, total: int) -> None:
        self.progress = f"{MENU}: removing annotations {done}/{total} functions"

    def run(self) -> None:
        try:
            functions = list(getattr(self.bv, "functions", None) or [])
            summary = adapter.remove_annotations(self.bv, functions, cancelled=lambda: bool(self.cancelled),
                                                 progress=self._progress)
            self.summary = summary
            text = _removal_text(summary, _view_title(self.bv))
            if summary.cancelled:
                text += f" Cancelled after {summary.scanned} of {len(functions)} functions."
            adapter.log("info", text)
            _tell(self.options, text, background=True)  # a one-line result, shown on the UI thread
        except Exception:
            _task_failed("Remove PEB/TEB Annotations")


def remove_view_annotations(bv) -> RemovalTask:
    """Command: remove this plugin's comment lines and tags from every function (a cancellable task)."""
    task = RemovalTask(bv)
    task.start()
    return task


def remove_function_annotations(bv, func) -> adapter.RemovalSummary:
    """Command: remove this plugin's comment lines and tags from one function."""
    return _removed(bv, [func], str(getattr(func, "name", "the function")))


def define_shared_data_command(bv) -> CommandTask:
    """Command: map and type KUSER_SHARED_DATA at its user-mode or kernel-mode address (a background task).

    The returned task's ``result`` is the address it was typed at.
    """
    bitness = adapter.view_bitness(bv)
    if bitness is None:
        raise ValueError("the view has no 32- or 64-bit address size")
    options = Options.from_settings(bv)

    def define() -> int:
        kernel = _kernel_mode(bv, options)
        result = adapter.define_shared_data(bv, bitness, kernel, options.windows_build)
        where = "kernel" if kernel else "user"
        segment = ("A zero-filled placeholder segment was added there: the contents (tick count, version numbers, "
                   "...) are not available statically, so the zeros it shows are not real values."
                   if result.created_segment else "The existing segment there was reused.")
        again = " SharedUserData was already defined and has been redefined." if result.redefined else ""
        label = builds.build(options.windows_build).label
        text = (f"KUSER_SHARED_DATA ({label} layout) typed as SharedUserData at {result.address:#x} ({where} mode). "
                f"{segment}{again}")
        adapter.log("info", text)
        _tell(options, text, background=True)
        address = result.address
        adapter.run_on_main_thread(lambda: adapter.navigate(bv, address))
        return address

    task = CommandTask("defining KUSER_SHARED_DATA", "Define KUSER_SHARED_DATA", define)
    task.start()
    return task


_LAYOUT_CHOICES = ("Memory image (sections at their RVAs)", "File (sections at their file offsets)")


class PeHeaderTask(bn.BackgroundTaskThread):
    """Type the PE headers and data directories of the image at an address (parse and placements included)."""

    def __init__(self, bv, address: int, mapped: bool, options: Optional[Options] = None) -> None:
        super().__init__(f"{MENU}: typing PE headers", True)
        self.bv = bv
        self.address = address
        self.mapped = mapped
        self.options = options or Options.from_settings(bv)
        self.summary: Optional[adapter.PeSummary] = None

    def _progress(self, done: int, total: int) -> None:
        self.progress = f"{MENU}: PE headers {done}/{total} structures and symbols"

    def run(self) -> None:
        try:
            self._apply()
        except Exception:
            _task_failed("Apply PE Header Types")

    def _apply(self) -> None:
        address, mapped = self.address, self.mapped
        try:
            summary = adapter.apply_pe_headers(self.bv, address, mapped=mapped, symbols=self.options.pe_symbols,
                                               build=self.options.windows_build,
                                               cancelled=lambda: bool(self.cancelled), progress=self._progress)
        except ParseError as exc:
            adapter.log("error", f"no valid PE headers at {address:#x}: {exc}")
            if adapter.ui_enabled():
                message = f"No valid PE headers at {address:#x}:\n{exc}"
                adapter.run_on_main_thread(lambda: adapter.show_message(MENU, message, error=True))
            return
        self.summary = summary
        for warning in summary.warnings:
            adapter.log("warn", warning)
        adapter.log("info", f"PE{summary.bitness} headers at {address:#x}: {len(summary.defined)} structures "
                            f"typed, {len(summary.symbols)} symbols defined"
                            + ("; cancelled" if summary.cancelled else ""))
        notes = [f"Layout: {'memory image' if mapped else 'file'}."]
        if summary.cancelled:
            notes.append("Cancelled: only the structures and symbols listed below were typed and defined.")
        if summary.pdb:
            notes.append(f"PDB: {escape_markdown(summary.pdb)}.")
        if summary.symbols:
            notes.append("Run 'Apply ntdll Prototypes' next to type the imports the new symbols name.")
        text = summary_markdown(
            f"{MENU}: PE{summary.bitness} headers at {address:#x}" + (" (cancelled)" if summary.cancelled else ""),
            [("Structures typed", len(summary.defined)), ("Symbols defined", len(summary.symbols)),
             ("Warnings", len(summary.warnings))],
            summary.warnings + summary.defined + summary.symbols, max_details=500, notes=notes)
        _report(self.bv, self.options, f"{MENU}: PE headers", text)
        bv = self.bv
        adapter.run_on_main_thread(lambda: adapter.navigate(bv, address))


def apply_pe_headers_command(bv, address: int) -> Optional[PeHeaderTask]:
    """Command: type the PE headers and every data directory of the image starting at ``address``.

    The layout question is asked here (on the UI thread); the parse and the
    typing run in a cancellable background task, which is returned (its
    ``summary`` is ``None`` when there are no valid headers).
    """
    if getattr(bv, "view_type", "") == "PE" and address == bv.start:
        mapped = True
    else:
        choice = adapter.ask_choice("How is the image at this address laid out?", f"{MENU}: PE headers",
                                    _LAYOUT_CHOICES)
        if choice is None:
            return None
        mapped = choice == 0
    task = PeHeaderTask(bv, address, mapped, Options.from_settings(bv))
    task.start()
    return task


def _layout_choices() -> List[Tuple[str, int]]:
    return [(name, headers.implied_bitness(name) or 64) for name in headers.layout_names()]


def _layout_label(name: str) -> str:
    bits = headers.implied_bitness(name)
    return f"{name} ({bits}-bit)" if bits else name


def show_type_layout(bv) -> Optional[str]:
    """Command: show the member offsets of a bundled structure."""
    choices = _layout_choices()
    labels = [_layout_label(name) for name, _bits in choices]
    picked = adapter.ask_choice("Structure", f"{MENU}: type layout", labels)
    if picked is None:
        return None
    name, bits = choices[picked]
    build = Options.from_settings(bv).windows_build
    layout = TypeTable.from_text(headers.bundle([name], build)).layout(name, bits)
    title = _layout_label(name)
    if name in builds.versioned_names():
        title += f", {builds.build(build).label} layout"
    markdown = layout_markdown(layout, title)
    adapter.show_report(bv, f"{MENU}: {name}", markdown, layout_text(layout))
    return markdown


def list_prototypes(bv) -> str:
    """Command: show every bundled prototype as it is applied in this view."""
    bitness = adapter.view_bitness(bv) or 64
    lines = [f"# {MENU}: bundled ntdll prototypes ({bitness}-bit)", "",
             f"{len(prototypes.PROTOTYPES)} exports and {len(prototypes.ALIAS_MAP)} Zw* aliases. 'Apply ntdll "
             "Prototypes' types functions and imports with these names; 'Apply Prototype at Address...' applies "
             "one by hand.", "", "| Export | Prototype |", "|---|---|"]
    for name in prototypes.PROTOTYPES:
        if not prototypes.exported_in(name, bitness):
            continue
        text = prototypes.render_prototype(name, bitness).replace("|", "\\|")
        lines.append(f"| {name} | `{text}` |")
    markdown = "\n".join(lines) + "\n"
    adapter.show_report(bv, f"{MENU}: bundled prototypes", markdown, markdown)
    return markdown


def _has_view(bv, *_args) -> bool:
    return bv is not None


def _has_bitness(bv, *_args) -> bool:
    return bv is not None and adapter.view_bitness(bv) is not None


def _has_x86_view(bv, *_args) -> bool:
    return bv is not None and adapter.view_is_x86(bv)


def _has_x86_function(bv, func) -> bool:
    return bv is not None and func is not None and adapter.function_bitness(func) is not None


COMMANDS = (
    ("register", "Define Native Types (PEB/TEB/PE)",
     "Define the PEB, TEB, loader, process parameter, KUSER_SHARED_DATA and PE header structures (optional: the "
     "other commands define what they need)",
     import_native_types, _has_bitness),
    ("register", "Apply ntdll Prototypes",
     "Type ntdll functions and imports by name (Nt*, Zw*, Rtl*, Ldr*, Etw*, Tp*, ...), GetProcAddress results with a "
     "constant name, and comment direct system calls",
     apply_ntdll_prototypes, _has_bitness),
    ("register_for_address", "Apply Prototype at Address...",
     "Type the function here (or the target of the call here) with the prototype of an ntdll export",
     apply_prototype_at_address, _has_bitness),
    ("register", "Annotate PEB/TEB Accesses",
     "Comment and tag FS/GS accesses (TEB in user mode, KPCR in drivers) and type pointer variables in all "
     "x86/x64 functions",
     annotate_view, _has_x86_view),
    ("register_for_function", "Annotate PEB/TEB Accesses in Current Function",
     "Comment and tag FS/GS accesses and type pointer variables in this function",
     annotate_function, _has_x86_function),
    ("register", "Remove PEB/TEB Annotations",
     "Remove the [nt-types] comment lines and tags from every function",
     remove_view_annotations, _has_view),
    ("register_for_function", "Remove PEB/TEB Annotations in Current Function",
     "Remove the [nt-types] comment lines and tags from this function",
     remove_function_annotations, _has_view),
    ("register", "Define KUSER_SHARED_DATA",
     "Map and type KUSER_SHARED_DATA at its fixed user-mode or kernel-mode address",
     define_shared_data_command, _has_bitness),
    ("register_for_address", "Apply PE Header Types at Address...",
     "Type the headers and every data directory of an image starting here, and name its imports and exports",
     apply_pe_headers_command, _has_view),
    ("register", "Show Type Layout...",
     "Show the member offsets of any bundled structure",
     show_type_layout, _has_view),
    ("register", "List Bundled Prototypes",
     "List every bundled ntdll prototype as it is applied in this view",
     list_prototypes, _has_view),
)


def register() -> None:
    """Register settings and commands once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True
    _register_settings()
    for method, name, description, action, check in COMMANDS:
        getattr(bn.PluginCommand, method)(f"{MENU}\\{name}", description, _safe(action), _safe_check(check))
