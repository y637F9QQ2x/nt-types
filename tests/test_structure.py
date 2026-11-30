"""Static rules: standard-library-only core, relative imports, no eval/exec/process/network modules."""

import ast
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "nt_types")
FORBIDDEN_MODULES = {"subprocess", "socket", "urllib", "http", "ftplib", "smtplib", "requests", "asyncio",
                     "multiprocessing", "ctypes", "pickle", "marshal"}


def _sources():
    files = [os.path.join(ROOT, "__init__.py")]
    for folder, _dirs, names in os.walk(PACKAGE):
        files.extend(os.path.join(folder, n) for n in sorted(names) if n.endswith(".py"))
    return files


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


@pytest.mark.parametrize("path", [p for p in _sources() if os.sep + "core" + os.sep in p],
                         ids=lambda p: os.path.relpath(p, ROOT))
def test_core_is_standard_library_only(path):
    for level, module in _imports(_tree(path)):
        if level == 0:
            assert module.partition(".")[0] in sys.stdlib_module_names, module


@pytest.mark.parametrize("path", _sources(), ids=lambda p: os.path.relpath(p, ROOT))
def test_no_dynamic_code(path):
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in ("eval", "exec", "compile", "__import__"), f"{node.func.id} at {node.lineno}"
