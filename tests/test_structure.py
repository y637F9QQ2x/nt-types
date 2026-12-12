"""Static rules: standard-library-only core, relative imports, no eval/exec/process/network modules, and a core
without file I/O or module-level mutable state."""

import ast
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "nt_types")
FORBIDDEN_MODULES = {"subprocess", "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "telnetlib", "xmlrpc",
                     "requests", "pickle", "marshal", "shelve", "ctypes", "multiprocessing", "webbrowser", "asyncio"}
DANGEROUS_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
DANGEROUS_OS = {"system", "popen", "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp",
                "spawnvpe", "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
                "startfile", "fork", "forkpty", "remove", "unlink"}


def _sources():
    files = [os.path.join(ROOT, "__init__.py")]
    for folder, _dirs, names in os.walk(PACKAGE):
        files.extend(os.path.join(folder, n) for n in sorted(names) if n.endswith(".py"))
    return files


def _core_sources():
    return [p for p in _sources() if os.sep + "core" + os.sep in p]


def _tree(path):
    with open(path, encoding="utf-8") as handle:
        return ast.parse(handle.read(), path)


def _imports(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield 0, alias.name
        elif isinstance(node, ast.ImportFrom):
            yield node.level, node.module or ""


@pytest.mark.parametrize("path", _sources(), ids=lambda p: os.path.relpath(p, ROOT))
def test_imports_are_relative_and_safe(path):
    for level, module in _imports(_tree(path)):
        top = module.partition(".")[0]
        if level == 0:
            assert top != "nt_types", f"absolute intra-package import {module}"
            assert top not in FORBIDDEN_MODULES, module
            assert top in sys.stdlib_module_names or top == "binaryninja", module


@pytest.mark.parametrize("path", _core_sources(), ids=lambda p: os.path.relpath(p, ROOT))
def test_core_is_standard_library_only(path):
    for level, module in _imports(_tree(path)):
        if level == 0:
            assert module.partition(".")[0] in sys.stdlib_module_names, module


@pytest.mark.parametrize("path", _sources(), ids=lambda p: os.path.relpath(p, ROOT))
def test_no_dynamic_code(path):
    for node in ast.walk(_tree(path)):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            assert func.id not in DANGEROUS_CALLS, f"{func.id} at {node.lineno}"
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            if func.value.id == "os":
                assert func.attr not in DANGEROUS_OS, f"os.{func.attr} at {node.lineno}"
            if func.value.id == "importlib":
                assert func.attr != "import_module", f"importlib.import_module at {node.lineno}"


@pytest.mark.parametrize("path", _core_sources(), ids=lambda p: os.path.relpath(p, ROOT))
def test_core_does_no_file_io(path):
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id != "open", f"open() at {node.lineno}"
        if isinstance(node, ast.Attribute):
            assert node.attr not in ("write_text", "write_bytes", "read_text", "read_bytes", "mkdir"), \
                f"{node.attr} at {node.lineno}"


def _deleted_at_top_level(tree):
    """Names the module ``del``s at top level: builders used while it is imported, then dropped."""
    return {target.id for node in tree.body if isinstance(node, ast.Delete)
            for target in node.targets if isinstance(target, ast.Name)}


@pytest.mark.parametrize("path", _core_sources(), ids=lambda p: os.path.relpath(p, ROOT))
def test_core_has_no_module_level_mutable_state(path):
    """Module-level names in the core are bound once to immutable values (or functions/classes)."""
    tree = _tree(path)
    builders = _deleted_at_top_level(tree)
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        names = [t.id for t in targets if isinstance(t, ast.Name)]
        if names == ["__all__"] or (names and set(names) <= builders):
            continue
        assert not isinstance(value, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)), \
            f"{os.path.relpath(path, ROOT)}:{node.lineno} binds a mutable container at module level"
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
            assert value.func.id not in {"list", "dict", "set", "bytearray", "defaultdict"}, \
                f"{os.path.relpath(path, ROOT)}:{node.lineno}"
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Global), f"{os.path.relpath(path, ROOT)}:{node.lineno} uses global state"
        if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and node.target.id == "__all__":
            raise AssertionError(f"{os.path.relpath(path, ROOT)} extends __all__ at run time")


def test_the_fake_api_is_the_one_under_test():
    import binaryninja

    assert getattr(binaryninja, "FAKE", False)
    assert os.path.abspath(binaryninja.__file__).startswith(os.path.join(ROOT, "tests", "fake_binaryninja"))
