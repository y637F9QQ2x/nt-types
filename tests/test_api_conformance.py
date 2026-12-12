"""Keep the fake Binary Ninja API honest: compare it, and the plugin's calls, with the real Python API sources.

The real sources are only parsed (``ast``), never imported, so no Binary Ninja
core or license is needed.  The module is skipped when no installation is
found; set ``BN_PYTHON_DIR`` to Binary Ninja's ``python`` directory (the one
that contains ``binaryninja/``) to check a specific installation.
"""

import ast
import functools
import inspect
import os
from pathlib import Path

import binaryninja as fake
import pytest

PACKAGE = Path(__file__).resolve().parent.parent / "nt_types"
SOURCES = (PACKAGE / "bn_adapter.py", PACKAGE / "plugin.py")


def _candidates():
    if os.environ.get("BN_PYTHON_DIR"):
        yield Path(os.environ["BN_PYTHON_DIR"])
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield Path(local) / "Programs" / "Vector35" / "BinaryNinja" / "python"
    for env in ("ProgramFiles", "ProgramFiles(x86)"):
        if os.environ.get(env):
            yield Path(os.environ[env]) / "Vector35" / "BinaryNinja" / "python"
    yield Path("/Applications/Binary Ninja.app/Contents/Resources/python")
    yield Path.home() / "binaryninja" / "python"
    yield Path("/opt/binaryninja/python")


API = next((p / "binaryninja" for p in _candidates() if (p / "binaryninja" / "binaryview.py").is_file()), None)
pytestmark = pytest.mark.skipif(API is None, reason="no Binary Ninja Python API sources found (set BN_PYTHON_DIR)")

MODULE_FUNCTIONS = {
    "log.py": ["log_debug", "log_info", "log_warn", "log_error"],
    "interaction.py": ["get_text_line_input", "get_choice_input", "show_message_box", "show_markdown_report"],
    "mainthread.py": ["execute_on_main_thread"],
    "__init__.py": ["core_ui_enabled"],
}
CLASS_METHODS = {
    ("binaryview.py", "BinaryView"): [
        "read", "get_type_by_name", "parse_types_from_string", "parse_type_string", "define_user_types",
        "define_user_type", "is_type_auto_defined", "query_metadata", "store_metadata", "get_symbols_of_type",
        "get_data_var_at", "define_user_data_var", "get_function_at", "get_functions_containing",
        "get_basic_blocks_at", "get_symbol_at", "get_string_at", "get_instruction_length", "get_tag_type",
        "create_tag_type", "get_segment_at", "add_user_segment", "get_comment_at", "set_comment_at",
        "define_user_symbol", "undoable_transaction", "show_markdown_report"],
    ("function.py", "Function"): [
        "get_comment_at", "set_comment_at", "set_user_type", "get_low_level_il_at", "get_reg_value_at",
        "is_var_user_defined", "create_user_var", "add_tag", "get_tags_at", "remove_user_address_tags_of_type"],
    ("plugin.py", "PluginCommand"): ["register", "register_for_address", "register_for_function"],
    ("plugin.py", "BackgroundTask"): ["__init__", "finish", "cancel"],
    ("plugin.py", "BackgroundTaskThread"): ["__init__", "run", "start", "join"],
    ("settings.py", "Settings"): ["__init__", "register_group", "register_setting", "contains", "get_bool",
                                  "get_string", "set_bool", "set_string"],
    ("types.py", "Symbol"): ["__init__"],
    ("types.py", "Type"): ["pointer"],
    ("typeparser.py", "TypeParser"): ["parse_types_from_source"],
    ("platform.py", "Platform"): ["get_type_by_name"],
}
ENUMS = ["SegmentFlag", "SettingsScope", "SymbolType", "TypeClass", "RegisterValueType", "TypeParserErrorSeverity",
         "MessageBoxButtonSet", "MessageBoxIcon", "MessageBoxButtonResult"]


@functools.lru_cache(maxsize=None)
def _tree(name):
    return ast.parse((API / name).read_text(encoding="utf-8"))


def _real_params(node):
    args = node.args
    names = [a.arg for a in args.posonlyargs + args.args]
    if names and names[0] in ("self", "cls"):
        names = names[1:]
    return names + [a.arg for a in args.kwonlyargs]


def _fake_params(func):
    params = [p.name for p in inspect.signature(func).parameters.values()
              if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]
    return params[1:] if params and params[0] in ("self", "cls") else params


def _class(tree, name):
    return next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == name)


@pytest.mark.parametrize("module, name", [(m, n) for m, names in MODULE_FUNCTIONS.items() for n in names])
def test_module_functions(module, name):
    real = next(n for n in _tree(module).body if isinstance(n, ast.FunctionDef) and n.name == name)
    assert _fake_params(getattr(fake, name)) == _real_params(real)


@pytest.mark.parametrize("module, cls, name", [(m, c, n) for (m, c), names in CLASS_METHODS.items() for n in names])
def test_class_methods(module, cls, name):
    real = next(n for n in _class(_tree(module), cls).body if isinstance(n, ast.FunctionDef) and n.name == name)
    method = inspect.getattr_static(getattr(fake, cls), name)
    if isinstance(method, (classmethod, staticmethod)):
        method = method.__func__
    real_params = [p for p in _real_params(real) if p != "handle"]
    assert _fake_params(method)[:len(real_params)] == real_params


def test_code_refs_signature_used_by_the_tests():
    real = next(n for n in _class(_tree("binaryview.py"), "BinaryView").body
                if isinstance(n, ast.FunctionDef) and n.name == "get_code_refs")
    assert _real_params(real) == ["addr", "length", "max_items"]  # what the view in test_plugin.py stands in for


def test_type_parser_result_fields():
    real = _class(_tree("typeparser.py"), "BasicTypeParserResult")
    fields = [n.target.id for n in real.body if isinstance(n, ast.AnnAssign)]
    assert fields == ["types", "variables", "functions"]
    assert list(inspect.signature(fake.BasicTypeParserResult).parameters) == fields


@pytest.mark.parametrize("name", ENUMS)
def test_enum_values(name):
    real = _class(_tree("enums.py"), name)
    values = {t.targets[0].id: ast.literal_eval(t.value) for t in real.body
              if isinstance(t, ast.Assign) and isinstance(t.targets[0], ast.Name)}
    assert {m.name: int(m.value) for m in getattr(fake, name)}.items() <= values.items()


def _star_exports(module):
    tree = _tree(f"{module}.py")
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "__all__" for t in node.targets):
            return set(ast.literal_eval(node.value))
    names = {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and not n.name.startswith("_")}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            names |= {t.id for t in node.targets if isinstance(t, ast.Name) and not t.id.startswith("_")}
        if isinstance(node, ast.ImportFrom) and node.level == 1:
            names |= {a.asname or a.name for a in node.names if a.name != "*" and not (a.asname or a.name).startswith("_")}
    return names


def _exported_names():
    names = set()
    for node in _tree("__init__.py").body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.ImportFrom) and node.level == 1 and node.module and \
                (API / f"{node.module}.py").is_file():
            if any(alias.name == "*" for alias in node.names):
                names |= _star_exports(node.module)
            else:
                names.update(alias.asname or alias.name for alias in node.names)
    return names


def _plugin_trees():
    return [ast.parse(source.read_text(encoding="utf-8")) for source in SOURCES]


def test_every_binaryninja_name_the_plugin_uses_is_exported():
    used = set()
    for tree in _plugin_trees():
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "bn":
                used.add(node.attr)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr" and \
                    len(node.args) >= 2 and isinstance(node.args[0], ast.Name) and node.args[0].id == "bn" and \
                    isinstance(node.args[1], ast.Constant):
                used.add(node.args[1].value)
    assert used >= {"PluginCommand", "Settings", "BackgroundTaskThread", "Symbol", "SymbolType", "Type",
                    "execute_on_main_thread", "core_ui_enabled", "TypeParser", "Platform"}
    assert used <= _exported_names(), used - _exported_names()
    assert used <= set(dir(fake)), used - set(dir(fake))


def test_bv_members_the_plugin_uses_exist_in_the_real_api():
    """Every ``bv.<method>(...)`` and ``getattr(bv, "...")`` names a real BinaryView member."""
    real = _class(_tree("binaryview.py"), "BinaryView")
    defined = {n.name for n in real.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    used = set()
    for tree in _plugin_trees():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                    isinstance(node.func.value, ast.Name) and node.func.value.id == "bv":
                used.add(node.func.attr)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr" and \
                    len(node.args) >= 2 and isinstance(node.args[0], ast.Name) and node.args[0].id == "bv" and \
                    isinstance(node.args[1], ast.Constant):
                used.add(node.args[1].value)
    assert {"read", "parse_type_string", "define_user_data_var", "query_metadata", "store_metadata"} <= used
    assert used <= defined, used - defined
