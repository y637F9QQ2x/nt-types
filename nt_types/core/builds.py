"""The Windows builds whose structure layouts nt-types knows, and what each one changes.

The bundled headers (:mod:`headers`) follow Windows 11 24H2.  For the older
builds below, :mod:`build_layouts` holds the definitions that differ: the PEB,
TEB, loader and process-parameter structures (64-bit and WoW64/32-bit), the
KPCR with the head of the processor block, ``KUSER_SHARED_DATA`` and the
embedded structures whose members moved (``GDI_TEB_BATCH``,
``XSTATE_CONFIGURATION``).  Their member names, offsets, sizes and bit widths come
from the public symbols of each build as the Vergilius Project renders them (its
C code is offered under CC0; see THIRD_PARTY_NOTICES.md); the tests check every member
against ``tests/data/build_layouts.json.gz``.  Every other bundled type has the
same layout in all of these builds.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, FrozenSet, Mapping, Tuple

from .build_layouts import OVERRIDES as _OVERRIDES

__all__ = [
    "BUILDS",
    "BUILD_KEYS",
    "Build",
    "DEFAULT_BUILD",
    "Override",
    "build",
    "overrides",
    "versioned_names",
]


@dataclass(frozen=True)
class Build:
    """A Windows release: setting value, display name and the exact build the layouts come from."""

    key: str
    label: str
    version: str


#: Oldest first; the last one is the build of the bundled headers.
BUILDS: Tuple[Build, ...] = (
    Build("7sp1", "Windows 7 SP1", "6.1.7601.17514"),
    Build("8.1", "Windows 8.1", "6.3.9600.17415"),
    Build("1507", "Windows 10 1507", "10.0.10240.16384"),
    Build("1809", "Windows 10 1809", "10.0.17763.107"),
    Build("22h2", "Windows 11 22H2", "10.0.22621.382"),
    Build("24h2", "Windows 11 24H2", "10.0.26100.9818"),
)
BUILD_KEYS: Tuple[str, ...] = tuple(b.key for b in BUILDS)
DEFAULT_BUILD = "24h2"
_BY_KEY: Mapping[str, Build] = MappingProxyType({b.key: b for b in BUILDS})


@dataclass(frozen=True)
class Override:
    """A definition that replaces the bundled one of the same name in one build."""

    name: str
    kind: str
    needs: Tuple[str, ...]
    refs: Tuple[str, ...]
    text: str


def _overrides() -> Dict[str, Mapping[str, Override]]:
    result: Dict[str, Mapping[str, Override]] = {}
    for key in BUILD_KEYS:
        entries = _OVERRIDES.get(key, ())
        result[key] = MappingProxyType({name: Override(name, kind, tuple(needs), tuple(refs), text.strip("\n"))
                                        for name, kind, needs, refs, text in entries})
    unknown = set(_OVERRIDES) - set(BUILD_KEYS)
    if unknown:  # pragma: no cover - guards the generated data
        raise ValueError(f"layout overrides for unknown builds: {', '.join(sorted(unknown))}")
    return result


_BY_BUILD: Mapping[str, Mapping[str, Override]] = MappingProxyType(_overrides())


def build(key: str) -> Build:
    """The :class:`Build` for a setting value (``"7sp1"``, ..., ``"24h2"``); ``ValueError`` for others."""
    found = _BY_KEY.get(key) if isinstance(key, str) else None
    if found is None:
        raise ValueError(f"unknown Windows build {key!r}; expected one of {', '.join(BUILD_KEYS)}")
    return found


def overrides(key: str) -> Mapping[str, Override]:
    """Name -> :class:`Override` of the definitions that differ from Windows 11 24H2 in build ``key``."""
    build(key)
    return _BY_BUILD[key]


def versioned_names() -> FrozenSet[str]:
    """Every type name whose definition differs in at least one build."""
    return frozenset(name for entries in _BY_BUILD.values() for name in entries)
