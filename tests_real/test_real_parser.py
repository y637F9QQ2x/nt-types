"""The bundled headers in Binary Ninja's own type parser: the 'bn' syntax must be accepted and lay out the
members exactly as the core layout engine says (otherwise every import silently falls back)."""

import pytest

binaryninja = pytest.importorskip("binaryninja")
if hasattr(binaryninja, "_reset_all"):  # pragma: no cover - the stub from tests/
    pytest.skip("the stub, not Binary Ninja", allow_module_level=True)

from nt_types.core import builds, headers, prototypes  # noqa: E402
from nt_types.core.layout import TypeTable  # noqa: E402


def _platform(name):
    try:
        return binaryninja.Platform[name]
    except Exception as exc:  # no license for headless use, or no Windows platforms
        pytest.skip(f"platform {name} unavailable: {exc}")


def _parse(text, platform):
    try:
        parser = binaryninja.TypeParser.default
        result, errors = parser.parse_types_from_source(text, "nt_types.h", platform, None)
    except RuntimeError as exc:
        pytest.skip(f"the type parser is unavailable: {exc}")
    fatal = [e for e in errors or () if int(e.severity) >= 4]
    assert result is not None and not fatal, "\n".join(str(e) for e in fatal)
    return {str(t.name): t.type for t in result.types}


@pytest.mark.parametrize("build", builds.BUILD_KEYS)
@pytest.mark.parametrize("platform_name, bits", [("windows-x86_64", 64), ("windows-x86", 32)])
def test_bn_syntax_is_accepted_with_the_same_layout(platform_name, bits, build):
    platform = _platform(platform_name)
    names = headers.layout_names()
    text = headers.bundle(names, build)
    parsed = _parse(text, platform)
    table = TypeTable.from_text(text)
    for name in headers.definable(headers.closure(names, build), build):
        assert name in parsed, name
        if headers.definitions(build)[name].kind == "enum":
            continue
        layout = table.layout(name, headers.implied_bitness(name) or bits)
        assert parsed[name].width == layout.size, name
        offsets = {m.name: m.offset for m in parsed[name].members if m.name}
        for member in layout.members:
            if member.padding or member.name not in offsets:
                continue
            assert offsets[member.name] == member.offset, f"{name}.{member.name}"


@pytest.mark.parametrize("platform_name, bits", [("windows-x86_64", 64), ("windows-x86", 32)])
def test_support_types_and_prototypes_parse(platform_name, bits):
    platform = _platform(platform_name)
    support = prototypes.support_closure(prototypes.SUPPORT_TYPES)
    text = headers.bundle(prototypes.header_types_for(support, bits)) + prototypes.support_header(support, bits)
    text += "\n".join(prototypes.render_prototype(n, bits).replace(" __noreturn", "") + ";"
                      for n in prototypes.PROTOTYPES)
    _parse(text, platform)
