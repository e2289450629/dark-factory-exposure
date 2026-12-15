"""Names, identifiers, version parsing/comparison, ranges, and weight arithmetic (spec §3, §9, §11)."""
from __future__ import annotations

import functools
import re

PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")

VersionTuple = tuple[int, int, int]
CompiledRange = tuple[VersionTuple | None, VersionTuple | None]


def is_valid_package(value: str) -> bool:
    return type(value) is str and PACKAGE_RE.fullmatch(value) is not None


def is_valid_id(value: str) -> bool:
    return type(value) is str and ID_RE.fullmatch(value) is not None


@functools.lru_cache(maxsize=65536)
def parse_version(text: str) -> VersionTuple:
    if type(text) is not str:
        raise ValueError("version must be a string")
    match = VERSION_RE.fullmatch(text)
    if match is None:
        raise ValueError(f"invalid version: {text!r}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def compile_ranges(ranges: list[dict]) -> tuple[CompiledRange, ...]:
    compiled: list[CompiledRange] = []
    for r in ranges:
        intro = parse_version(r["introduced"]) if r["introduced"] is not None else None
        fixed = parse_version(r["fixed"]) if r["fixed"] is not None else None
        compiled.append((intro, fixed))
    return tuple(compiled)


def version_in_compiled_ranges(v: VersionTuple, ranges: tuple[CompiledRange, ...]) -> bool:
    for intro, fixed in ranges:
        if (intro is None or v >= intro) and (fixed is None or v < fixed):
            return True
    return False


def version_in_ranges(v_text: str, ranges: list[dict]) -> bool:
    v = parse_version(v_text)
    for r in ranges:
        intro = r["introduced"]
        fixed = r["fixed"]
        if (intro is None or v >= parse_version(intro)) and (fixed is None or v < parse_version(fixed)):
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
