from __future__ import annotations

import json
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALLOWED_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)(\.(0|[1-9]\d*))?$")
SERVER_VERSION_RE = re.compile(r"^v?(\d+)([.-](\d+))?([.-](\d+))?$")
REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}


@pytest.fixture(scope="module")
def manifest():
    with open(os.path.join(ROOT, "plugin.json"), encoding="utf-8") as handle:
        return json.load(handle)


def _license_text():
    with open(os.path.join(ROOT, "LICENSE"), encoding="utf-8") as handle:
        return handle.read()


def test_required_keys_and_types(manifest):
    for key, expected in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], expected), key
        assert not isinstance(manifest[key], bool), key
    assert manifest["pluginmetadataversion"] == 2


def test_name(manifest):
    name = manifest["name"]
    assert name == "NT Native Types"
    assert 0 < len(name) <= 64
    assert not any(word in name.lower() for word in FORBIDDEN_NAME_WORDS)


def test_type_api_and_platforms(manifest):
    assert manifest["type"] and set(manifest["type"]) <= ALLOWED_TYPES
    assert manifest["type"] == ["helper"]
    assert manifest["api"] == ["python3"]
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["installinstructions"]) == {"Darwin", "Linux", "Windows"}
    assert all(isinstance(text, str) and text for text in manifest["installinstructions"].values())
    for platform in manifest["platforms"]:
        assert manifest["installinstructions"][platform] == \
            "Install via the Extension Manager (Plugins > Manage Extensions)."


def test_descriptions(manifest):
    assert manifest["description"] == "Windows PEB/TEB/PE header types, ntdll prototypes and FS/GS access annotation"
    assert 0 < len(manifest["description"]) <= 80


def test_longdescription_is_shown_instead_of_the_readme(manifest):
    """100+ characters replace the README in the Extension Manager, where relative links would break."""
    from nt_types.plugin import COMMANDS

    long = manifest["longdescription"]
    assert 100 <= len(long) < 4000
    assert "\n## Features\n" in long and "\n## Usage\n" in long
    assert "Plugins > NT Types" in long and "Settings > NT Types" in long
    for _method, name, _description, _action, _check in COMMANDS:
        assert name.replace(" in Current Function", "") in long, name
    assert not re.search(r"\]\((?!https?://)", long), "relative link"
    for credited in ("phnt", "Winsider Seminars & Solutions", "Vergilius", "CC0",
                     "Not affiliated with or endorsed by"):
        assert credited in long, credited
    _assert_modest(long)


#: Claims of superiority that the shipped text must not make (crediting others is meant to be modest).
IMMODEST = re.compile(r"\b(?:first|best|better|faster|fastest|superior|unrivalled|unmatched|state[- ]of[- ]the[- ]art)\b"
                      r"|\b(?:the|an?) only\b|\bonly (?:plugin|extension|tool)\b", re.IGNORECASE)


def _assert_modest(text):
    found = IMMODEST.search(text)
    assert found is None, found and found.group(0)


def test_version(manifest):
    from nt_types import __version__

    version = manifest["version"]
    assert version == "1.1.5" == __version__
    assert VERSION_RE.match(version) and SERVER_VERSION_RE.match(version)
    assert len(version) <= 16


def test_author_and_minimum_version(manifest):
    assert manifest["author"] == "Kazuma Matsumoto"
    assert len(manifest["author"]) <= 128
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["dependencies"] == {}


def test_license_matches_file(manifest):
    text = _license_text()
    assert manifest["license"] == {"name": "MIT", "text": text}
    assert text.startswith("MIT License\n\nCopyright (c) 2026 Kazuma Matsumoto\n\nPermission is hereby granted")
    assert "THE SOFTWARE IS PROVIDED \"AS IS\"" in text
    assert text.rstrip().endswith("SOFTWARE.")


def test_root_files_exist():
    for name in ("plugin.json", "LICENSE", "README.md", "__init__.py", "pyproject.toml", ".gitignore"):
        assert os.path.isfile(os.path.join(ROOT, name)), name


def test_gitignore_entries():
    with open(os.path.join(ROOT, ".gitignore"), encoding="utf-8") as handle:
        entries = set(handle.read().split())
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/"} <= entries


def test_pytest_configuration():
    with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as handle:
        text = handle.read()
    assert text.splitlines()[0] == \
        "# NT Native Types is a Binary Ninja plugin, not an installable Python distribution."
    assert "[tool.pytest.ini_options]" in text
    assert 'testpaths = ["tests"]' in text
    assert 'addopts = "--import-mode=importlib -q"' in text
    assert 'include = ["nt_types/core/*"]' in text and "fail_under = 90" in text  # the core coverage gate


def test_gitattributes_normalises_line_endings():
    with open(os.path.join(ROOT, ".gitattributes"), "rb") as handle:
        assert handle.read() == b"* text=auto eol=lf\n"


def _workflow(name):
    with open(os.path.join(ROOT, ".github", "workflows", name), encoding="utf-8") as handle:
        return handle.read()


def test_ci_runs_every_os_and_python_with_core_coverage():
    ci = _workflow("ci.yml")
    assert "os: [ubuntu-latest, windows-latest]" in ci
    assert "macos" not in ci.lower()  # no macOS job anywhere (matrix, include: entries or another job)
    assert 'python-version: ["3.10", "3.11", "3.12", "3.13"]' in ci and "fail-fast: false" in ci
    assert "python -m coverage run -m pytest tests/" in ci and "python -m coverage report" in ci
    release = _workflow("release.yml")
    assert "Vector35/plugin_actions@v1" in release and "workflow_dispatch" in release


ATTRIBUTION_PHRASES = ("co-authored" + "-by", "generated " + "with " + "cla" + "ude", "anthro" + "pic",
                       "cla" + "ude" + ".ai", "cla" + "ude " + "code", "chat" + "gpt", "large language " + "model",
                       "as an " + "ai ")
"""Spelled in pieces so that this file does not match itself."""


def _readme():
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        return handle.read()


def test_readme_has_no_ai_wording():
    lowered = _readme().lower()
    for phrase in ATTRIBUTION_PHRASES:
        assert phrase not in lowered, phrase


def test_readme_credits_the_prior_art():
    readme = _readme()
    assert "\n## Prior art\n" in readme
    section = " ".join(readme.split("\n## Prior art\n", 1)[1].split("\n## ", 1)[0].split())  # lines joined
    for credited in ("phnt", "github.com/winsiderss/phnt", "Winsider Seminars & Solutions", "(MIT)", "Vergilius",
                     "vergiliusproject.com", "type libraries", "syscall-resolver", "api-typer",
                     "No code from these projects is used", "not affiliated with or endorsed by",
                     "Binary Ninja", "platform types", "gsbase", "6.0.10905", "binjaextras",
                     "github.com/xorhex/binjaextras", "rtypes", "github.com/tinysec/rtypes", "(GPL-3.0)",
                     "IDA_PHNT_TYPES", "github.com/Dump-GUY/IDA_PHNT_TYPES"):
        assert credited in section, credited
    assert "documented Win32 API" not in section  # Binary Ninja's own Windows types are listed as measured
    lowered = section.lower()
    assert "first" not in lowered  # no "first" or "only" claims
    assert not re.search(r"\b(?:the|an?) only\b|\bonly (?:plugin|extension|tool)\b", lowered)
    _assert_modest(section)
    for credited in ("CC0", "Microsoft", "Vector 35", "grateful"):
        assert credited in section, credited
    assert "Winsider Seminars & Solutions, the Vergilius Project, Microsoft or Vector 35" in section


def _notices():
    with open(os.path.join(ROOT, "THIRD_PARTY_NOTICES.md"), encoding="utf-8") as handle:
        return handle.read()


def test_third_party_notices_reproduce_each_license():
    notices = _notices()
    assert "Copyright (c) 2022 Winsider Seminars & Solutions, Inc." in notices  # phnt, MIT
    assert "C/C++ code provided by the Service is licensed to you under Creative Commons\nZero License." in notices
    assert "github.com/Vector35/sample_plugin" in notices and "github.com/Vector35/binaryninja-api" in notices
    assert notices.count("The above copyright notice and this permission notice shall be included in all") == 2
    _assert_modest(notices)


def test_readme_license_section():
    readme = _readme()
    assert readme.endswith("\n\nMIT, see [LICENSE](LICENSE).\n")
    license_section = readme.split("\n## License\n", 1)[1]
    assert "THIRD_PARTY_NOTICES.md" in license_section and "phnt" in license_section
    assert "Kazuma Matsumoto" not in readme  # formal metadata only (LICENSE, plugin.json), no byline


def test_readme_documents_every_command_and_setting():
    from nt_types.plugin import COMMANDS, SETTINGS

    readme = _readme()
    for section in ("## Installation", "## Commands", "## Settings", "## Limitations", "## Prior art",
                    "## Development", "## License"):
        assert f"\n{section}\n" in readme, section
    assert "`Plugins > NT Types`" in readme and "`Settings > NT Types`" in readme
    for _method, name, _description, _action, _check in COMMANDS:
        assert name.replace(" in Current Function", "") in readme, name
    for name, props in SETTINGS:
        assert f"`nt_types.{name}`" in readme, name
        assert f"| `nt_types.{name}` | {props['title']} |" in readme, name  # each key beside its title


def test_test_data_files_are_small():
    data = os.path.join(ROOT, "tests", "data")
    for name in sorted(os.listdir(data)):
        assert os.path.getsize(os.path.join(data, name)) <= 64 * 1024, name


def test_test_data_provenance_names_every_file():
    data = os.path.join(ROOT, "tests", "data")
    with open(os.path.join(data, "PROVENANCE.md"), encoding="utf-8") as handle:
        provenance = handle.read()
    for name in sorted(os.listdir(data)):
        if name != "PROVENANCE.md":
            assert f"## `{name}`" in provenance, name
    assert "Creative Commons Zero" in provenance and "Winsider Seminars & Solutions" in provenance


#: Spelled in pieces so that this file does not match itself.
PERSONAL_PATHS = re.compile("|".join([r"[A-Za-z]:[\\/]+" + "Us" + "ers[\\\\/]", r"[A-Za-z]:[\\/]+" + "To" + "ols[\\\\/]",
                                      "/" + "home/[a-z]", "/" + "Users/[A-Za-z]", "App" + "Data[\\\\/]"]),
                            re.IGNORECASE)
SKIPPED_DIRS = {".git", "__pycache__", ".pytest_cache", "htmlcov"}


def _shipped_files():
    for folder, dirs, names in os.walk(ROOT):
        dirs[:] = sorted(d for d in dirs if d not in SKIPPED_DIRS)
        for name in sorted(names):
            if name != ".coverage" and not name.endswith(".pyc"):
                yield os.path.join(folder, name)


def test_no_personal_or_machine_paths_in_any_file():
    import gzip

    checked = 0
    for path in _shipped_files():
        with open(path, "rb") as handle:
            data = handle.read()
        if path.endswith(".gz"):
            data = gzip.decompress(data)
        text = data.decode("utf-8", errors="replace")
        found = PERSONAL_PATHS.search(text)
        assert found is None, f"{os.path.relpath(path, ROOT)}: {found and found.group(0)}"
        checked += 1
    assert checked > 40
