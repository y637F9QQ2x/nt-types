"""Load the repository's entry point the way Binary Ninja does: as a package with a name it chooses."""

import importlib.util
import os
import random
import string
import sys

import binaryninja as bn
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXPECTED_COMMANDS = {
    "NT Types\\Define Native Types (PEB/TEB/PE)",
    "NT Types\\Apply ntdll Prototypes",
    "NT Types\\Apply Prototype at Address...",
    "NT Types\\Annotate PEB/TEB Accesses",
    "NT Types\\Annotate PEB/TEB Accesses in Current Function",
    "NT Types\\Remove PEB/TEB Annotations",
    "NT Types\\Remove PEB/TEB Annotations in Current Function",
    "NT Types\\Define KUSER_SHARED_DATA",
    "NT Types\\Apply PE Header Types at Address...",
    "NT Types\\Show Type Layout...",
    "NT Types\\List Bundled Prototypes",
}


def _package_name():
    return "pkg_" + "".join(random.choice(string.ascii_lowercase) for _ in range(12))


def _load(package):
    spec = importlib.util.spec_from_file_location(package, os.path.join(ROOT, "__init__.py"),
                                                  submodule_search_locations=[ROOT])
    module = importlib.util.module_from_spec(spec)
    sys.modules[package] = module
    spec.loader.exec_module(module)
    return module


def _unload(package):
    for name in [m for m in sys.modules if m == package or m.startswith(package + ".")]:
        del sys.modules[name]


def test_entry_point_registers_under_any_package_name():
    package = _package_name()
    try:
        _load(package)
        assert {c["name"] for c in bn.PluginCommand.registered} == EXPECTED_COMMANDS
        assert f"{package}.nt_types.plugin" in sys.modules  # relative imports resolved inside the package
    finally:
        _unload(package)


def test_import_errors_inside_the_plugin_are_not_hidden(monkeypatch):
    # Inside Binary Ninja a broken plugin module must reach the log, not silently drop the commands.
    package = _package_name()
    monkeypatch.setitem(sys.modules, f"{package}.nt_types.plugin", None)  # "import ...plugin" raises ImportError
    try:
        with pytest.raises(ImportError, match="nt_types.plugin"):
            _load(package)
        assert bn.PluginCommand.registered == []
    finally:
        _unload(package)


def test_entry_point_is_silent_without_binary_ninja(monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # "import binaryninja" now raises ImportError
    package = _package_name()
    try:
        _load(package)  # completes without an exception
        assert bn.PluginCommand.registered == []
        assert f"{package}.nt_types.plugin" not in sys.modules
    finally:
        _unload(package)
