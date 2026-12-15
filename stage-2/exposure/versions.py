"""Names, identifiers, multi-ecosystem version parsing/comparison, ranges, and weight arithmetic (Stage 2)."""
from __future__ import annotations

import functools
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
ECOSYSTEM_SET = frozenset(ECOSYSTEMS)
MAX_VERSION_LEN = 64

PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

_N = r"(?:0|[1-9][0-9]{0,8})"
_N_RE = re.compile(_N)
_PLAIN_RE = re.compile(rf"({_N})\.({_N})\.({_N})")
_WREN_RE = re.compile(
    rf"({_N})\.({_N})\.({_N})"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
_HERON_RE = re.compile(
    rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?"
)
_CRANE_RE = re.compile(rf"(?:({_N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_TEN_DIGITS_RE = re.compile(r"[0-9]{10}")
_CRANE_RUN_RE = re.compile(r"([^0-9]*)([0-9]*)")

_HERON_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_CRANE_END = ((0,), 0)

VersionOrder = tuple
CompiledRange = tuple[VersionOrder | None, VersionOrder | None]


def is_valid_ecosystem(value: object) -> bool:
    return type(value) is str and value in ECOSYSTEM_SET


def is_valid_package(value: object) -> bool:
    return type(value) is str and PACKAGE_RE.fullmatch(value) is not None


def is_valid_id(value: object) -> bool:
    return type(value) is str and ID_RE.fullmatch(value) is not None


def _parse_plain(text: str) -> tuple[int, int, int]:
    m = _PLAIN_RE.fullmatch(text)
    if m is None:
        raise ValueError(f"invalid plain version: {text!r}")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _parse_wren(text: str) -> tuple:
    m = _WREN_RE.fullmatch(text)
    if m is None:
        raise ValueError(f"invalid wren version: {text!r}")
    core = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    pre = m.group(4)
    if pre is None:
        return (core, 1, ())
    ids: list[tuple[int, int | str]] = []
    for ident in pre.split("."):
        if ident.isdigit():
            if _N_RE.fullmatch(ident) is None:
                raise ValueError(f"invalid numeric pre-release identifier in wren version: {text!r}")
            # Spec Stage 2 wren: numeric identifier is NEWER than alphanumeric identifier.
            ids.append((1, int(ident)))
        else:
            ids.append((0, ident))
    return (core, 0, tuple(ids))


def _parse_heron(text: str) -> tuple:
    m = _HERON_RE.fullmatch(text)
    if m is None:
        raise ValueError(f"invalid heron version: {text!r}")
    epoch, release, pre_kind, pre_n, dot_kind, dot_n = m.groups()
    nums = [int(part) for part in release.split(".")]
    while nums and nums[-1] == 0:
        nums.pop()
    if pre_kind is not None:
        kind, suffix_n = pre_kind, int(pre_n)
    elif dot_kind is not None:
        kind, suffix_n = dot_kind, int(dot_n)
    else:
        kind, suffix_n = None, 0
    return (int(epoch) if epoch is not None else 0, tuple(nums), _HERON_RANK[kind], suffix_n)


def _crane_char_weight(ch: str) -> int:
    # Spec Stage 2 crane: '~' < end-of-run (0) < ASCII letters < '.' < '+'
    if ch == "~":
        return -1
    if ch == ".":
        return 300
    if ch == "+":
        return 301
    return ord(ch)


def _crane_part_order(text: str) -> tuple:
    runs = [
        ((*map(_crane_char_weight, non_digits), 0), int(digits) if digits else 0)
        for non_digits, digits in _CRANE_RUN_RE.findall(text)
        if non_digits or digits
    ]
    return (*runs, _CRANE_END)


def _parse_crane(text: str) -> tuple:
    m = _CRANE_RE.fullmatch(text)
    if m is None or _TEN_DIGITS_RE.search(text) is not None:
        raise ValueError(f"invalid crane version: {text!r}")
    epoch, upstream, revision = m.groups()
    return (
        int(epoch) if epoch is not None else 0,
        _crane_part_order(upstream),
        _crane_part_order(revision if revision is not None else "0"),
    )


_PARSERS = {
    "plain": _parse_plain,
    "wren": _parse_wren,
    "heron": _parse_heron,
    "crane": _parse_crane,
}


@functools.lru_cache(maxsize=131072)
def parse_version_order(ecosystem: str, text: str) -> VersionOrder:
    """Return comparable order key for `text` under `ecosystem`, or raise ValueError."""
    if ecosystem not in _PARSERS or type(text) is not str or not text.isascii() or len(text) > MAX_VERSION_LEN:
        raise ValueError(f"invalid {ecosystem!r} version: {text!r}")
    return _PARSERS[ecosystem](text)


def parse_version(text: str) -> tuple[int, int, int]:
    """Compatibility helper for plain MAJOR.MINOR.PATCH versions."""
    return parse_version_order("plain", text)


def compile_ranges(ecosystem: str, ranges: list[dict]) -> tuple[CompiledRange, ...]:
    compiled: list[CompiledRange] = []
    for r in ranges:
        intro = parse_version_order(ecosystem, r["introduced"]) if r["introduced"] is not None else None
        fixed = parse_version_order(ecosystem, r["fixed"]) if r["fixed"] is not None else None
        compiled.append((intro, fixed))
    return tuple(compiled)


def version_in_compiled_ranges(v: VersionOrder, ranges: tuple[CompiledRange, ...]) -> bool:
    for intro, fixed in ranges:
        if (intro is None or v >= intro) and (fixed is None or v < fixed):
            return True
    return False


def severity_fix_days(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def fix_by_day(opened_day: int, severity: int) -> int:
    return opened_day + severity_fix_days(severity)


def exposure_weight(criticality: int, severity: int, exploited: bool, overdue: bool) -> int:
    return criticality * severity * (10 if exploited else 1) * (5 if overdue else 1)
