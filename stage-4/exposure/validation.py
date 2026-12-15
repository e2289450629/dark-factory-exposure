"""Strict JSON parsing, canonical serialization, and Stage 4 request/query/export validators."""
from __future__ import annotations

import json
import re
from typing import Any

from .errors import validation_failed
from .versions import (
    compile_ranges,
    fix_by_day,
    is_valid_ecosystem,
    is_valid_id,
    is_valid_package,
    parse_version_order,
    version_in_compiled_ranges,
)

_UINT_RE = re.compile(r"0|[1-9][0-9]*")
_LIMIT_RE = re.compile(r"[0-9]+")


def _reject_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant not allowed: {token}")


def _strict_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON object key: {k!r}")
        obj[k] = v
    return obj


def parse_json_object(raw_bytes: bytes) -> dict[str, Any]:
    if not raw_bytes:
        raise validation_failed("request body must be a JSON object")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise validation_failed("request body must be valid UTF-8") from None
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_strict_object_pairs,
            parse_constant=_reject_constant,
        )
    except (json.JSONDecodeError, ValueError) as exc:
        raise validation_failed(f"malformed JSON body: {exc}") from None
    if type(parsed) is not dict:
        raise validation_failed("request body must be a JSON object")
    return parsed


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _check_keys(obj: dict[str, Any], allowed: set[str], required: set[str], label: str) -> None:
    keys = set(obj.keys())
    extra = keys - allowed
    if extra:
        raise validation_failed(f"unexpected field(s) in {label}: {', '.join(sorted(extra))}")
    missing = required - keys
    if missing:
        raise validation_failed(f"missing required field(s) in {label}: {', '.join(sorted(missing))}")


def _validate_int(value: Any, name: str, min_val: int | None = None, max_val: int | None = None) -> int:
    if type(value) is not int:
        raise validation_failed(f"{name} must be an integer")
    if min_val is not None and value < min_val:
        raise validation_failed(f"{name} must be >= {min_val}")
    if max_val is not None and value > max_val:
        raise validation_failed(f"{name} must be <= {max_val}")
    return value


def _validate_bool(value: Any, name: str) -> bool:
    if type(value) is not bool:
        raise validation_failed(f"{name} must be a boolean")
    return value


def _validate_non_empty_str(value: Any, name: str) -> str:
    if type(value) is not str or len(value) == 0:
        raise validation_failed(f"{name} must be a non-empty string")
    return value


def _validate_id(value: Any, name: str) -> str:
    if not is_valid_id(value):
        raise validation_failed(f"{name} must match ^[A-Za-z0-9_.:-]{{1,64}}$")
    return value


def _validate_ecosystem(value: Any, name: str = "ecosystem") -> str:
    if not is_valid_ecosystem(value):
        raise validation_failed(f"{name} must be one of plain, wren, heron, crane")
    return value


def _validate_optional_ecosystem(obj: dict[str, Any], name: str = "ecosystem") -> str:
    if "ecosystem" not in obj:
        return "plain"
    return _validate_ecosystem(obj["ecosystem"], name)


def _validate_package(value: Any, name: str) -> str:
    if not is_valid_package(value):
        raise validation_failed(f"{name} must match ^[a-z0-9][a-z0-9-]{{0,63}}$")
    return value


def _validate_version(ecosystem: str, value: Any, name: str) -> str:
    if type(value) is not str:
        raise validation_failed(f"{name} must be a version string")
    try:
        parse_version_order(ecosystem, value)
    except ValueError:
        raise validation_failed(f"{name} is not a valid {ecosystem} version") from None
    return value


def _validate_windows(value: Any, name: str) -> list[int]:
    if type(value) is not list or len(value) == 0:
        raise validation_failed(f"{name} must be a non-empty list of integers 0..6")
    seen: set[int] = set()
    out: list[int] = []
    for item in value:
        w = _validate_int(item, f"{name} element", 0, 6)
        if w in seen:
            raise validation_failed(f"{name} must not contain duplicate days")
        seen.add(w)
        out.append(w)
    return out


def _validate_range(ecosystem: str, value: Any, name: str) -> dict[str, str | None]:
    if type(value) is not dict:
        raise validation_failed(f"{name} must be an object")
    _check_keys(value, {"introduced", "fixed"}, {"introduced", "fixed"}, name)
    intro = value["introduced"]
    fixed = value["fixed"]
    intro_v = None
    fixed_v = None
    if intro is not None:
        _validate_version(ecosystem, intro, f"{name}.introduced")
        intro_v = parse_version_order(ecosystem, intro)
    if fixed is not None:
        _validate_version(ecosystem, fixed, f"{name}.fixed")
        fixed_v = parse_version_order(ecosystem, fixed)
    if intro_v is not None and fixed_v is not None and not (intro_v < fixed_v):
        raise validation_failed(f"{name}.introduced must be older than {name}.fixed")
    return {"introduced": intro, "fixed": fixed}


def _validate_ranges(ecosystem: str, value: Any, name: str = "ranges") -> list[dict[str, str | None]]:
    if type(value) is not list or not (1 <= len(value) <= 10):
        raise validation_failed(f"{name} must be a list of 1 to 10 ranges")
    return [_validate_range(ecosystem, r, f"{name}[{i}]") for i, r in enumerate(value)]


def _validate_requires(ecosystem: str, own_package: str, value: Any, name: str = "requires") -> list[dict[str, Any]]:
    if type(value) is not list or len(value) > 10:
        raise validation_failed(f"{name} must be a list of at most 10 requirements")
    seen_pkgs: set[str] = set()
    out: list[dict[str, Any]] = []
    for i, item in enumerate(value):
        if type(item) is not dict:
            raise validation_failed(f"{name}[{i}] must be an object")
        _check_keys(item, {"package", "range"}, {"package", "range"}, f"{name}[{i}]")
        pkg = _validate_package(item["package"], f"{name}[{i}].package")
        if pkg == own_package:
            raise validation_failed(f"{name}[{i}].package cannot require itself ({own_package})")
        if pkg in seen_pkgs:
            raise validation_failed(f"duplicate required package in {name}: {pkg}")
        seen_pkgs.add(pkg)
        rng = _validate_range(ecosystem, item["range"], f"{name}[{i}].range")
        out.append({"package": pkg, "range": rng})
    return out


def validate_idempotency_key(header_values: list[str]) -> str:
    if len(header_values) != 1:
        raise validation_failed("Idempotency-Key header is required")
    key = header_values[0]
    if type(key) is not str or not (1 <= len(key) <= 200):
        raise validation_failed("Idempotency-Key header must be 1 to 200 characters")
    if "\r" in key or "\n" in key or "\x00" in key:
        raise validation_failed("Idempotency-Key header contains illegal characters")
    return key


def validate_reset(body: dict[str, Any]) -> dict[str, Any]:
    req = {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
    _check_keys(body, req, req, "reset body")

    feed_token = _validate_non_empty_str(body["feed_token"], "feed_token")
    scanner_token = _validate_non_empty_str(body["scanner_token"], "scanner_token")
    ops_token = _validate_non_empty_str(body["ops_token"], "ops_token")

    tokens_seen: set[str] = set()
    for name, tok in (("feed_token", feed_token), ("scanner_token", scanner_token), ("ops_token", ops_token)):
        if tok in tokens_seen:
            raise validation_failed(f"duplicate token in reset body: {name}")
        tokens_seen.add(tok)

    raw_teams = body["teams"]
    if type(raw_teams) is not list:
        raise validation_failed("teams must be a list")
    teams: list[dict[str, str]] = []
    team_ids: set[str] = set()
    for i, item in enumerate(raw_teams):
        if type(item) is not dict:
            raise validation_failed(f"teams[{i}] must be an object")
        _check_keys(item, {"team_id", "token"}, {"team_id", "token"}, f"teams[{i}]")
        tid = _validate_id(item["team_id"], f"teams[{i}].team_id")
        tok = _validate_non_empty_str(item["token"], f"teams[{i}].token")
        if tid in team_ids:
            raise validation_failed(f"duplicate team_id: {tid}")
        if tok in tokens_seen:
            raise validation_failed(f"duplicate token for team {tid}")
        team_ids.add(tid)
        tokens_seen.add(tok)
        teams.append({"team_id": tid, "token": tok})

    raw_deps = body["deployments"]
    if type(raw_deps) is not list:
        raise validation_failed("deployments must be a list")
    deployments: list[dict[str, Any]] = []
    dep_ids: set[str] = set()
    for i, item in enumerate(raw_deps):
        if type(item) is not dict:
            raise validation_failed(f"deployments[{i}] must be an object")
        dreq = {"deployment_id", "team_id", "criticality", "windows"}
        _check_keys(item, dreq, dreq, f"deployments[{i}]")
        did = _validate_id(item["deployment_id"], f"deployments[{i}].deployment_id")
        tid = _validate_id(item["team_id"], f"deployments[{i}].team_id")
        if did in dep_ids:
            raise validation_failed(f"duplicate deployment_id: {did}")
        if tid not in team_ids:
            raise validation_failed(f"deployments[{i}].team_id {tid!r} is not a listed team")
        crit = _validate_int(item["criticality"], f"deployments[{i}].criticality", 1, 5)
        windows = _validate_windows(item["windows"], f"deployments[{i}].windows")
        dep_ids.add(did)
        deployments.append({
            "deployment_id": did,
            "team_id": tid,
            "criticality": crit,
            "windows": windows,
        })

    return {
        "teams": teams,
        "deployments": deployments,
        "feed_token": feed_token,
        "scanner_token": scanner_token,
        "ops_token": ops_token,
    }


def validate_token_rotation(body: dict[str, Any]) -> dict[str, Any]:
    _check_keys(body, {"role", "team_id", "token", "day"}, {"token", "day"}, "token body")
    has_role = "role" in body
    has_team = "team_id" in body
    if has_role == has_team:
        raise validation_failed("body must specify exactly one of role or team_id")
    token = _validate_non_empty_str(body["token"], "token")
    day = _validate_int(body["day"], "day", 0)
    if has_role:
        role = body["role"]
        if role not in ("feed", "scanner"):
            raise validation_failed("role must be 'feed' or 'scanner'")
        return {"role": role, "token": token, "day": day}
    team_id = _validate_id(body["team_id"], "team_id")
    return {"team_id": team_id, "token": token, "day": day}


def validate_release(body: dict[str, Any]) -> dict[str, Any]:
    _check_keys(
        body,
        {"ecosystem", "package", "version", "day", "requires"},
        {"package", "version", "day"},
        "release body",
    )
    eco = _validate_optional_ecosystem(body)
    pkg = _validate_package(body["package"], "package")
    ver = _validate_version(eco, body["version"], "version")
    day = _validate_int(body["day"], "day", 0)
    requires = _validate_requires(eco, pkg, body["requires"], "requires") if "requires" in body else []
    return {
        "ecosystem": eco,
        "package": pkg,
        "version": ver,
        "day": day,
        "requires": requires,
    }


def validate_yank(body: dict[str, Any]) -> dict[str, Any]:
    _check_keys(body, {"ecosystem", "package", "version", "day"}, {"package", "version", "day"}, "yank body")
    eco = _validate_optional_ecosystem(body)
    return {
        "ecosystem": eco,
        "package": _validate_package(body["package"], "package"),
        "version": _validate_version(eco, body["version"], "version"),
        "day": _validate_int(body["day"], "day", 0),
    }


def validate_freeze(body: dict[str, Any]) -> dict[str, Any]:
    req = {"deployment_id", "from", "until", "day"}
    _check_keys(body, req, req, "freeze body")
    dep_id = _validate_id(body["deployment_id"], "deployment_id")
    day = _validate_int(body["day"], "day", 0)
    from_day = _validate_int(body["from"], "from", day)
    until_day = _validate_int(body["until"], "until", from_day)
    return {"deployment_id": dep_id, "from": from_day, "until": until_day, "day": day}


def validate_acceptance(body: dict[str, Any]) -> dict[str, Any]:
    req = {"deployment_id", "advisory_id", "until", "day"}
    _check_keys(body, req, req, "acceptance body")
    dep_id = _validate_id(body["deployment_id"], "deployment_id")
    adv_id = _validate_id(body["advisory_id"], "advisory_id")
    day = _validate_int(body["day"], "day", 0)
    until_day = _validate_int(body["until"], "until", day)
    return {"deployment_id": dep_id, "advisory_id": adv_id, "until": until_day, "day": day}


def validate_advisory(body: dict[str, Any]) -> dict[str, Any]:
    req = {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}
    _check_keys(body, req | {"ecosystem"}, req, "advisory body")
    eco = _validate_optional_ecosystem(body)
    return {
        "advisory_id": _validate_id(body["advisory_id"], "advisory_id"),
        "ecosystem": eco,
        "package": _validate_package(body["package"], "package"),
        "ranges": _validate_ranges(eco, body["ranges"], "ranges"),
        "severity": _validate_int(body["severity"], "severity", 0, 100),
        "likelihood": _validate_int(body["likelihood"], "likelihood", 0, 1000),
        "day": _validate_int(body["day"], "day", 0),
    }


def validate_amendment(body: dict[str, Any], ecosystem: str) -> dict[str, Any]:
    _check_keys(body, {"day", "ranges", "severity"}, {"day"}, "amendment body")
    has_ranges = "ranges" in body
    has_sev = "severity" in body
    if not has_ranges and not has_sev:
        raise validation_failed("amendment must specify at least one of ranges or severity")
    out: dict[str, Any] = {"day": _validate_int(body["day"], "day", 0)}
    if has_ranges:
        out["ranges"] = _validate_ranges(ecosystem, body["ranges"], "ranges")
    if has_sev:
        out["severity"] = _validate_int(body["severity"], "severity", 0, 100)
    return out


def validate_withdrawal(body: dict[str, Any]) -> dict[str, Any]:
    _check_keys(body, {"day"}, {"day"}, "withdrawal body")
    return {"day": _validate_int(body["day"], "day", 0)}


def validate_exploited(body: dict[str, Any]) -> dict[str, Any]:
    _check_keys(body, {"day", "since"}, {"day"}, "exploited body")
    day = _validate_int(body["day"], "day", 0)
    out: dict[str, Any] = {"day": day}
    if "since" in body:
        out["since"] = _validate_int(body["since"], "since", 0, day)
    return out


def validate_scan(body: dict[str, Any]) -> dict[str, Any]:
    _check_keys(body, {"day", "packages"}, {"day", "packages"}, "scan body")
    day = _validate_int(body["day"], "day", 0)
    raw_pkgs = body["packages"]
    if type(raw_pkgs) is not list:
        raise validation_failed("packages must be a list")
    seen_pkgs: set[tuple[str, str]] = set()
    pkgs: list[dict[str, str]] = []
    for i, item in enumerate(raw_pkgs):
        if type(item) is not dict:
            raise validation_failed(f"packages[{i}] must be an object")
        _check_keys(item, {"ecosystem", "package", "version"}, {"package", "version"}, f"packages[{i}]")
        eco = _validate_optional_ecosystem(item, f"packages[{i}].ecosystem")
        pkg = _validate_package(item["package"], f"packages[{i}].package")
        ver = _validate_version(eco, item["version"], f"packages[{i}].version")
        key = (eco, pkg)
        if key in seen_pkgs:
            raise validation_failed(f"duplicate package in scan: {eco}/{pkg}")
        seen_pkgs.add(key)
        pkgs.append({"ecosystem": eco, "package": pkg, "version": ver})
    return {"day": day, "packages": pkgs}


def validate_change(body: dict[str, Any]) -> dict[str, Any]:
    _check_keys(body, {"day", "criticality", "windows"}, {"day"}, "change body")
    has_crit = "criticality" in body
    has_win = "windows" in body
    if not has_crit and not has_win:
        raise validation_failed("change must specify at least one of criticality or windows")
    out: dict[str, Any] = {"day": _validate_int(body["day"], "day", 0)}
    if has_crit:
        out["criticality"] = _validate_int(body["criticality"], "criticality", 1, 5)
    if has_win:
        out["windows"] = _validate_windows(body["windows"], "windows")
    return out


def validate_plan(body: dict[str, Any]) -> dict[str, Any]:
    _check_keys(body, {"day", "slots"}, {"day", "slots"}, "plan body")
    return {
        "day": _validate_int(body["day"], "day", 0),
        "slots": _validate_int(body["slots"], "slots", 0, 1000),
    }


def _parse_as_of_value(raw_val: str, min_as_of: int, max_as_of: int) -> int:
    if not _UINT_RE.fullmatch(raw_val):
        raise validation_failed("as_of must be an integer day")
    val = int(raw_val)
    if val < min_as_of or val > max_as_of:
        raise validation_failed(f"as_of must be between {min_as_of} and {max_as_of}")
    return val


def _parse_known_value(raw_val: str, min_known: int, max_known: int) -> int:
    if not _UINT_RE.fullmatch(raw_val):
        raise validation_failed("known must be an integer day")
    val = int(raw_val)
    if val < min_known or val > max_known:
        raise validation_failed(f"known must be between {min_known} and {max_known}")
    return val


def validate_as_of_only_query(
    query_items: list[tuple[str, str]], min_as_of: int, max_as_of: int
) -> int | None:
    seen: dict[str, str] = {}
    for k, v in query_items:
        if k != "as_of":
            raise validation_failed(f"unexpected query parameter: {k}")
        if k in seen:
            raise validation_failed(f"duplicate query parameter: {k}")
        seen[k] = v
    if "as_of" not in seen:
        return None
    return _parse_as_of_value(seen["as_of"], min_as_of, max_as_of)


def validate_summary_query(
    query_items: list[tuple[str, str]], min_as_of: int, min_known_day: int, max_day: int
) -> tuple[int | None, int | None]:
    seen: dict[str, str] = {}
    for k, v in query_items:
        if k not in ("as_of", "known"):
            raise validation_failed(f"unexpected query parameter: {k}")
        if k in seen:
            raise validation_failed(f"duplicate query parameter: {k}")
        seen[k] = v

    as_of: int | None = None
    if "as_of" in seen:
        as_of = _parse_as_of_value(seen["as_of"], min_as_of, max_day)

    known: int | None = None
    if "known" in seen:
        if as_of is None:
            raise validation_failed("known requires as_of")
        known = _parse_known_value(seen["known"], max(as_of, min_known_day), max_day)

    return as_of, known


def validate_exposures_query(
    query_items: list[tuple[str, str]], min_as_of: int, min_known_day: int, max_day: int
) -> dict[str, Any]:
    allowed = {"deployment_id", "ecosystem", "limit", "after", "as_of", "known"}
    seen: dict[str, str] = {}
    for k, v in query_items:
        if k not in allowed:
            raise validation_failed(f"unexpected query parameter: {k}")
        if k in seen:
            raise validation_failed(f"duplicate query parameter: {k}")
        seen[k] = v

    # Spec Stage 3 & Stage 4: as_of is checked AFTER limit and after; known AFTER as_of.
    limit = 100
    if "limit" in seen:
        raw_limit = seen["limit"]
        if not _LIMIT_RE.fullmatch(raw_limit):
            raise validation_failed("limit must be an integer from 1 to 500")
        limit = int(raw_limit)
        if not (1 <= limit <= 500):
            raise validation_failed("limit must be an integer from 1 to 500")

    after: tuple[str, str] | None = None
    if "after" in seen:
        raw_after = seen["after"]
        parts = raw_after.split("/")
        if len(parts) != 2 or not is_valid_id(parts[0]) or not is_valid_id(parts[1]):
            raise validation_failed("after must be <deployment_id>/<advisory_id>")
        after = (parts[0], parts[1])

    as_of: int | None = None
    if "as_of" in seen:
        as_of = _parse_as_of_value(seen["as_of"], min_as_of, max_day)

    known: int | None = None
    if "known" in seen:
        if as_of is None:
            raise validation_failed("known requires as_of")
        known = _parse_known_value(seen["known"], max(as_of, min_known_day), max_day)

    ecosystem: str | None = None
    if "ecosystem" in seen:
        ecosystem = _validate_ecosystem(seen["ecosystem"], "ecosystem")

    deployment_id: str | None = seen.get("deployment_id")
    return {
        "deployment_id": deployment_id,
        "ecosystem": ecosystem,
        "limit": limit,
        "after": after,
        "as_of": as_of,
        "known": known,
    }


def _validate_scan_packages_list(
    raw_pkgs: Any, label: str, release_keys: set[tuple[str, str, tuple]]
) -> list[dict[str, str]]:
    if type(raw_pkgs) is not list:
        raise validation_failed(f"{label} must be a list")
    spkgs: list[dict[str, str]] = []
    sseen: set[tuple[str, str]] = set()
    for k_idx, pitem in enumerate(raw_pkgs):
        if type(pitem) is not dict:
            raise validation_failed(f"{label}[{k_idx}] must be an object")
        _check_keys(
            pitem,
            {"ecosystem", "package", "version"},
            {"ecosystem", "package", "version"},
            f"{label}[{k_idx}]",
        )
        eco = _validate_ecosystem(pitem["ecosystem"], f"{label}[{k_idx}].ecosystem")
        p = _validate_package(pitem["package"], f"{label}[{k_idx}].package")
        v = _validate_version(eco, pitem["version"], f"{label}[{k_idx}].version")
        if (eco, p) in sseen:
            raise validation_failed(f"duplicate package in {label}: {eco}/{p}")
        if (eco, p, parse_version_order(eco, v)) not in release_keys:
            raise validation_failed(f"{label} references unreleased {eco}/{p} {v}")
        sseen.add((eco, p))
        spkgs.append({"ecosystem": eco, "package": p, "version": v})
    return spkgs


def validate_export_document(doc: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize Stage 1 (v1), Stage 2 (v2), Stage 3 (v3), or Stage 4 (v4) export documents."""
    if doc.get("format") != "exposure-state":
        raise validation_failed("invalid export format marker")
    version = doc.get("version")
    if type(version) is not int or version not in (1, 2, 3, 4):
        raise validation_failed("unsupported export version")

    if version == 4:
        return _validate_export_v4(doc)
    return _validate_export_legacy(doc, version)


def _validate_export_legacy(doc: dict[str, Any], version: int) -> dict[str, Any]:
    base_req = {
        "format",
        "version",
        "initialized",
        "highest_accepted_day",
        "teams",
        "deployments",
        "active_tokens",
        "used_tokens",
        "releases",
        "advisories",
        "exposures",
        "plans",
        "idempotency",
    }
    if version == 1:
        req = base_req
    elif version == 2:
        req = base_req | {"freezes"}
    else:
        req = base_req | {"freezes", "min_as_of", "exposure_history"}
    _check_keys(doc, req, req, "export document")

    initialized = _validate_bool(doc["initialized"], "initialized")
    highest_day = _validate_int(doc["highest_accepted_day"], "highest_accepted_day", 0)
    if version == 3:
        min_as_of = _validate_int(doc["min_as_of"], "min_as_of", 0, highest_day)
    else:
        min_as_of = highest_day
    # Spec Stage 4: after importing stage-3 (or earlier), scans < highest_day are 409 stale_time,
    # and known < highest_day is 422 validation_failed.
    min_scan_day = highest_day
    min_known_day = highest_day

    # Teams
    raw_teams = doc["teams"]
    if type(raw_teams) is not list:
        raise validation_failed("teams must be a list")
    teams: list[str] = []
    team_set: set[str] = set()
    for i, tid in enumerate(raw_teams):
        _validate_id(tid, f"teams[{i}]")
        if tid in team_set:
            raise validation_failed(f"duplicate team_id in export: {tid}")
        team_set.add(tid)
        teams.append(tid)

    # Releases
    raw_releases = doc["releases"]
    if type(raw_releases) is not list:
        raise validation_failed("releases must be a list")
    releases: list[dict[str, Any]] = []
    release_keys: set[tuple[str, str, tuple]] = set()
    for i, item in enumerate(raw_releases):
        if type(item) is not dict:
            raise validation_failed(f"releases[{i}] must be an object")
        if version == 1:
            _check_keys(item, {"package", "version", "day"}, {"package", "version", "day"}, f"releases[{i}]")
            eco = "plain"
            yanked_day = None
            raw_reqs = []
        elif version == 2:
            rreq = {"ecosystem", "package", "version", "day", "yanked_day"}
            _check_keys(item, rreq, rreq, f"releases[{i}]")
            eco = _validate_ecosystem(item["ecosystem"], f"releases[{i}].ecosystem")
            yanked_day = item["yanked_day"]
            raw_reqs = []
        else:
            rreq = {"ecosystem", "package", "version", "day", "yanked_day", "requires"}
            _check_keys(item, rreq, rreq, f"releases[{i}]")
            eco = _validate_ecosystem(item["ecosystem"], f"releases[{i}].ecosystem")
            yanked_day = item["yanked_day"]
            raw_reqs = item["requires"]
        pkg = _validate_package(item["package"], f"releases[{i}].package")
        ver = _validate_version(eco, item["version"], f"releases[{i}].version")
        day = _validate_int(item["day"], f"releases[{i}].day", 0, highest_day)
        if yanked_day is not None:
            _validate_int(yanked_day, f"releases[{i}].yanked_day", day, highest_day)
        reqs = _validate_requires(eco, pkg, raw_reqs, f"releases[{i}].requires") if version == 3 else []
        vkey = parse_version_order(eco, ver)
        if (eco, pkg, vkey) in release_keys:
            raise validation_failed(f"duplicate release in export: {eco}/{pkg} {ver}")
        release_keys.add((eco, pkg, vkey))
        releases.append({
            "ecosystem": eco,
            "package": pkg,
            "version": ver,
            "day": day,
            "yanked_day": yanked_day,
            "requires": reqs,
        })

    # Deployments
    raw_deps = doc["deployments"]
    if type(raw_deps) is not list:
        raise validation_failed("deployments must be a list")
    deployments: list[dict[str, Any]] = []
    dep_map: dict[str, dict[str, Any]] = {}
    for i, item in enumerate(raw_deps):
        if type(item) is not dict:
            raise validation_failed(f"deployments[{i}] must be an object")
        dreq = {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"}
        if version == 3:
            dreq = dreq | {"criticality_history", "windows_history", "scan_history"}
        _check_keys(item, dreq, dreq, f"deployments[{i}]")
        did = _validate_id(item["deployment_id"], f"deployments[{i}].deployment_id")
        if did in dep_map:
            raise validation_failed(f"duplicate deployment_id in export: {did}")
        tid = _validate_id(item["team_id"], f"deployments[{i}].team_id")
        if tid not in team_set:
            raise validation_failed(f"deployments[{i}].team_id not in teams")
        crit = _validate_int(item["criticality"], f"deployments[{i}].criticality", 1, 5)
        windows = _validate_windows(item["windows"], f"deployments[{i}].windows")
        last_scan = item["last_scan_day"]
        if last_scan is not None:
            _validate_int(last_scan, f"deployments[{i}].last_scan_day", 0, highest_day)

        pkgs: dict[tuple[str, str], str] = {}
        raw_pkgs = item["packages"]
        if version == 1:
            if type(raw_pkgs) is not dict:
                raise validation_failed(f"deployments[{i}].packages must be an object")
            for p, v in raw_pkgs.items():
                _validate_package(p, f"deployments[{i}].packages key")
                _validate_version("plain", v, f"deployments[{i}].packages[{p}]")
                vkey = parse_version_order("plain", v)
                if ("plain", p, vkey) not in release_keys:
                    raise validation_failed(f"deployments[{i}] runs unreleased plain/{p} {v}")
                pkgs[("plain", p)] = v
        else:
            plist = _validate_scan_packages_list(raw_pkgs, f"deployments[{i}].packages", release_keys)
            for pitem in plist:
                pkgs[(pitem["ecosystem"], pitem["package"])] = pitem["version"]

        if last_scan is None and pkgs:
            raise validation_failed(f"deployments[{i}] has packages without last_scan_day")

        if version == 3:
            crit_hist: list[list[Any]] = []
            raw_ch = item["criticality_history"]
            if type(raw_ch) is not list or len(raw_ch) == 0:
                raise validation_failed(f"deployments[{i}].criticality_history must be non-empty")
            prev_d = -1
            for j, entry in enumerate(raw_ch):
                if type(entry) is not list or len(entry) != 2:
                    raise validation_failed(f"deployments[{i}].criticality_history[{j}] must be [day, criticality]")
                ed = _validate_int(entry[0], f"criticality_history[{j}][0]", 0, highest_day)
                ec = _validate_int(entry[1], f"criticality_history[{j}][1]", 1, 5)
                if ed <= prev_d:
                    raise validation_failed(f"deployments[{i}].criticality_history days must strictly increase")
                prev_d = ed
                crit_hist.append([ed, 0, ec])
            if crit_hist[-1][2] != crit:
                raise validation_failed(f"deployments[{i}].criticality mismatch with history")

            win_hist: list[list[Any]] = []
            raw_wh = item["windows_history"]
            if type(raw_wh) is not list or len(raw_wh) == 0:
                raise validation_failed(f"deployments[{i}].windows_history must be non-empty")
            prev_d = -1
            for j, entry in enumerate(raw_wh):
                if type(entry) is not list or len(entry) != 2:
                    raise validation_failed(f"deployments[{i}].windows_history[{j}] must be [day, windows]")
                ed = _validate_int(entry[0], f"windows_history[{j}][0]", 0, highest_day)
                ew = _validate_windows(entry[1], f"windows_history[{j}][1]")
                if ed <= prev_d:
                    raise validation_failed(f"deployments[{i}].windows_history days must strictly increase")
                prev_d = ed
                win_hist.append([ed, 0, ew])
            if win_hist[-1][2] != windows:
                raise validation_failed(f"deployments[{i}].windows mismatch with history")

            scans: list[dict[str, Any]] = []
            raw_sh = item["scan_history"]
            if type(raw_sh) is not list:
                raise validation_failed(f"deployments[{i}].scan_history must be a list")
            prev_d = -1
            for j, entry in enumerate(raw_sh):
                if type(entry) is not dict:
                    raise validation_failed(f"deployments[{i}].scan_history[{j}] must be an object")
                _check_keys(entry, {"day", "packages"}, {"day", "packages"}, f"deployments[{i}].scan_history[{j}]")
                sd = _validate_int(entry["day"], f"scan_history[{j}].day", 0, highest_day)
                if sd <= prev_d:
                    raise validation_failed(f"deployments[{i}].scan_history days must strictly increase")
                prev_d = sd
                spkgs = _validate_scan_packages_list(entry["packages"], f"scan_history[{j}].packages", release_keys)
                scans.append({"day": sd, "seq": 0, "packages": spkgs})
            if (last_scan is None and scans) or (last_scan is not None and (not scans or scans[-1]["day"] != last_scan)):
                raise validation_failed(f"deployments[{i}].last_scan_day mismatch with scan_history")
        else:
            crit_hist = [[min_as_of, 0, crit]]
            win_hist = [[min_as_of, 0, list(windows)]]
            scans = (
                [
                    {
                        "day": last_scan,
                        "seq": 0,
                        "packages": [
                            {"ecosystem": eco, "package": p, "version": v}
                            for (eco, p), v in sorted(pkgs.items())
                        ],
                    }
                ]
                if last_scan is not None
                else []
            )

        dep_obj = {
            "deployment_id": did,
            "team_id": tid,
            "criticality": crit,
            "windows": windows,
            "packages": [
                {"ecosystem": eco, "package": p, "version": v}
                for (eco, p), v in sorted(pkgs.items())
            ],
            "packages_map": pkgs,
            "last_scan_day": last_scan,
            "criticality_history": crit_hist,
            "windows_history": win_hist,
            "scans": scans,
        }
        dep_map[did] = dep_obj
        deployments.append(dep_obj)

    # Tokens
    active_tokens, used_tokens, expected_callers = _validate_tokens_block(doc, team_set, initialized)

    # Freezes
    freezes = _validate_freezes_block(doc.get("freezes", []) if version >= 2 else [], dep_map, highest_day)

    if not initialized and (
        teams
        or deployments
        or releases
        or used_tokens
        or doc["advisories"]
        or doc["exposures"]
        or doc["plans"]
        or freezes
        or doc["idempotency"]
        or highest_day != 0
        or (version == 3 and doc["exposure_history"])
    ):
        raise validation_failed("uninitialized export cannot contain state")

    # Advisories
    raw_advs = doc["advisories"]
    if type(raw_advs) is not list:
        raise validation_failed("advisories must be a list")
    advisories: list[dict[str, Any]] = []
    adv_map: dict[str, dict[str, Any]] = {}
    adv_by_pkg: dict[tuple[str, str], list[tuple[str, tuple]]] = {}
    for i, item in enumerate(raw_advs):
        if type(item) is not dict:
            raise validation_failed(f"advisories[{i}] must be an object")
        areq = {"advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"}
        if version >= 2:
            areq = areq | {"ecosystem"}
        _check_keys(item, areq, areq, f"advisories[{i}]")
        eco = "plain" if version == 1 else _validate_ecosystem(item["ecosystem"], f"advisories[{i}].ecosystem")
        aid = _validate_id(item["advisory_id"], f"advisories[{i}].advisory_id")
        if aid in adv_map:
            raise validation_failed(f"duplicate advisory_id in export: {aid}")
        pkg = _validate_package(item["package"], f"advisories[{i}].package")
        ranges = _validate_ranges(eco, item["ranges"], f"advisories[{i}].ranges")
        sev = _validate_int(item["severity"], f"advisories[{i}].severity", 0, 100)
        lik = _validate_int(item["likelihood"], f"advisories[{i}].likelihood", 0, 1000)
        pub = _validate_int(item["published_day"], f"advisories[{i}].published_day", 0, highest_day)
        exp_day = item["exploited_day"]
        if exp_day is not None:
            _validate_int(exp_day, f"advisories[{i}].exploited_day", pub, highest_day)
        compiled = compile_ranges(eco, ranges)
        adv_obj = {
            "advisory_id": aid,
            "ecosystem": eco,
            "package": pkg,
            "ranges": ranges,
            "compiled_ranges": compiled,
            "severity": sev,
            "likelihood": lik,
            "published_day": pub,
            "exploited_day": exp_day,
            "exploited_accepted_seq": 0 if exp_day is not None else None,
            "amended_day": None,
            "withdrawn_day": None,
            "withdrawn_seq": None,
            "revisions": [{"day": pub, "seq": 0, "ranges": ranges, "severity": sev}],
        }
        adv_map[aid] = adv_obj
        adv_by_pkg.setdefault((eco, pkg), []).append((aid, compiled))
        advisories.append(adv_obj)

    # Exposures (current open exposures)
    raw_exps = doc["exposures"]
    if type(raw_exps) is not list:
        raise validation_failed("exposures must be a list")
    exposures: list[dict[str, Any]] = []
    exp_seen: set[tuple[str, str]] = set()
    for i, item in enumerate(raw_exps):
        if type(item) is not dict:
            raise validation_failed(f"exposures[{i}] must be an object")
        ereq = {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by"}
        if version >= 2:
            ereq = ereq | {"ecosystem"}
        _check_keys(item, ereq, ereq, f"exposures[{i}]")
        eco = "plain" if version == 1 else _validate_ecosystem(item["ecosystem"], f"exposures[{i}].ecosystem")
        did = _validate_id(item["deployment_id"], f"exposures[{i}].deployment_id")
        aid = _validate_id(item["advisory_id"], f"exposures[{i}].advisory_id")
        if did not in dep_map or aid not in adv_map:
            raise validation_failed(f"exposures[{i}] references unknown deployment or advisory")
        if (did, aid) in exp_seen:
            raise validation_failed(f"duplicate exposure in export: {did}/{aid}")
        pkg = _validate_package(item["package"], f"exposures[{i}].package")
        ver = _validate_version(eco, item["version"], f"exposures[{i}].version")
        opened = _validate_int(item["opened_day"], f"exposures[{i}].opened_day", 0, highest_day)
        fby = _validate_int(item["fix_by"], f"exposures[{i}].fix_by", 0)
        adv = adv_map[aid]
        dep = dep_map[did]
        if eco != adv["ecosystem"] or pkg != adv["package"] or dep["packages_map"].get((eco, pkg)) != ver:
            raise validation_failed(f"exposures[{i}] does not match deployment running package")
        if fby != fix_by_day(opened, adv["severity"]):
            raise validation_failed(f"exposures[{i}].fix_by inconsistent with opened_day and severity")
        if not version_in_compiled_ranges(parse_version_order(eco, ver), adv["compiled_ranges"]):
            raise validation_failed(f"exposures[{i}] version is not inside advisory ranges")
        exp_seen.add((did, aid))
        exposures.append({
            "deployment_id": did,
            "advisory_id": aid,
            "ecosystem": eco,
            "package": pkg,
            "version": ver,
            "opened_day": opened,
            "fix_by": fby,
        })

    # Verify completeness of open exposures against Rule 2
    for did, dep in dep_map.items():
        for (eco, pkg), ver in dep["packages_map"].items():
            pkg_advs = adv_by_pkg.get((eco, pkg))
            if not pkg_advs:
                continue
            vkey = parse_version_order(eco, ver)
            for aid, compiled in pkg_advs:
                if version_in_compiled_ranges(vkey, compiled):
                    if (did, aid) not in exp_seen:
                        raise validation_failed(f"export missing open exposure {did}/{aid}")

    # Exposure history -> imported_base at seq=0 (guarantees exact pre-upgrade history + post-upgrade replay!)
    imported_base: list[dict[str, Any]] = []
    if version == 3:
        raw_eh = doc["exposure_history"]
        if type(raw_eh) is not list:
            raise validation_failed("exposure_history must be a list")
        open_in_hist: set[tuple[str, str]] = set()
        for i, item in enumerate(raw_eh):
            if type(item) is not dict:
                raise validation_failed(f"exposure_history[{i}] must be an object")
            hreq = {
                "deployment_id",
                "advisory_id",
                "ecosystem",
                "package",
                "opened_day",
                "fix_by",
                "closed_day",
                "version_history",
            }
            _check_keys(item, hreq, hreq, f"exposure_history[{i}]")
            did = _validate_id(item["deployment_id"], f"exposure_history[{i}].deployment_id")
            aid = _validate_id(item["advisory_id"], f"exposure_history[{i}].advisory_id")
            if did not in dep_map or aid not in adv_map:
                raise validation_failed(f"exposure_history[{i}] references unknown deployment or advisory")
            eco = _validate_ecosystem(item["ecosystem"], f"exposure_history[{i}].ecosystem")
            pkg = _validate_package(item["package"], f"exposure_history[{i}].package")
            adv = adv_map[aid]
            if eco != adv["ecosystem"] or pkg != adv["package"]:
                raise validation_failed(f"exposure_history[{i}] ecosystem/package mismatch with advisory")
            opened = _validate_int(item["opened_day"], f"exposure_history[{i}].opened_day", 0, highest_day)
            fby = _validate_int(item["fix_by"], f"exposure_history[{i}].fix_by", 0)
            if fby != fix_by_day(opened, adv["severity"]):
                raise validation_failed(f"exposure_history[{i}].fix_by inconsistent")
            closed = item["closed_day"]
            if closed is not None:
                _validate_int(closed, f"exposure_history[{i}].closed_day", opened, highest_day)
            raw_vh = item["version_history"]
            if type(raw_vh) is not list or len(raw_vh) == 0:
                raise validation_failed(f"exposure_history[{i}].version_history must be non-empty")
            vh: list[list[Any]] = []
            prev_d = -1
            for j, entry in enumerate(raw_vh):
                if type(entry) is not list or len(entry) != 2:
                    raise validation_failed(f"exposure_history[{i}].version_history[{j}] must be [day, version]")
                vd = _validate_int(entry[0], f"version_history[{j}][0]", opened, highest_day)
                vv = _validate_version(eco, entry[1], f"version_history[{j}][1]")
                if vd <= prev_d:
                    raise validation_failed(f"exposure_history[{i}].version_history days must strictly increase")
                prev_d = vd
                vh.append([vd, vv])
            if closed is None:
                if (did, aid) in open_in_hist:
                    raise validation_failed(f"duplicate open exposure in exposure_history: {did}/{aid}")
                open_in_hist.add((did, aid))
            imported_base.append({
                "deployment_id": did,
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "opened_day": opened,
                "closed_day": closed,
                "version_history": vh,
            })
        if open_in_hist != exp_seen:
            raise validation_failed("exposure_history open set does not match exposures")
    else:
        for exp in exposures:
            imported_base.append({
                "deployment_id": exp["deployment_id"],
                "advisory_id": exp["advisory_id"],
                "ecosystem": exp["ecosystem"],
                "package": exp["package"],
                "opened_day": exp["opened_day"],
                "closed_day": None,
                "version_history": [[exp["opened_day"], exp["version"]]],
            })

    plans = _validate_plans_block(doc["plans"], version, highest_day)
    idem = _validate_idem_block(doc["idempotency"], expected_callers)

    return {
        "initialized": initialized,
        "highest_accepted_day": highest_day,
        "min_as_of": min_as_of,
        "min_scan_day": min_scan_day,
        "min_known_day": min_known_day,
        "seq": 0,
        "day_jumps": [],
        "has_imported_base": True,
        "imported_base": imported_base,
        "teams": teams,
        "deployments": [
            {
                "deployment_id": d["deployment_id"],
                "team_id": d["team_id"],
                "criticality": d["criticality"],
                "windows": d["windows"],
                "packages": d["packages"],
                "last_scan_day": d["last_scan_day"],
                "criticality_history": d["criticality_history"],
                "windows_history": d["windows_history"],
                "scans": d["scans"],
            }
            for d in deployments
        ],
        "active_tokens": active_tokens,
        "used_tokens": sorted(used_tokens),
        "releases": releases,
        "advisories": [
            {
                "advisory_id": a["advisory_id"],
                "ecosystem": a["ecosystem"],
                "package": a["package"],
                "ranges": a["ranges"],
                "severity": a["severity"],
                "likelihood": a["likelihood"],
                "published_day": a["published_day"],
                "exploited_day": a["exploited_day"],
                "exploited_accepted_seq": a["exploited_accepted_seq"],
                "amended_day": a["amended_day"],
                "withdrawn_day": a["withdrawn_day"],
                "withdrawn_seq": a["withdrawn_seq"],
                "revisions": a["revisions"],
            }
            for a in advisories
        ],
        "acceptances": [],
        "plans": plans,
        "freezes": freezes,
        "idempotency": idem,
    }


def _validate_export_v4(doc: dict[str, Any]) -> dict[str, Any]:
    req = {
        "format",
        "version",
        "initialized",
        "highest_accepted_day",
        "min_as_of",
        "min_scan_day",
        "min_known_day",
        "seq",
        "day_jumps",
        "has_imported_base",
        "imported_base",
        "teams",
        "deployments",
        "active_tokens",
        "used_tokens",
        "releases",
        "advisories",
        "acceptances",
        "plans",
        "freezes",
        "idempotency",
    }
    _check_keys(doc, req, req, "export document")

    initialized = _validate_bool(doc["initialized"], "initialized")
    highest_day = _validate_int(doc["highest_accepted_day"], "highest_accepted_day", 0)
    min_as_of = _validate_int(doc["min_as_of"], "min_as_of", 0, highest_day)
    min_scan_day = _validate_int(doc["min_scan_day"], "min_scan_day", 0, highest_day)
    min_known_day = _validate_int(doc["min_known_day"], "min_known_day", 0, highest_day)
    seq = _validate_int(doc["seq"], "seq", 0)
    has_imported_base = _validate_bool(doc["has_imported_base"], "has_imported_base")

    raw_jumps = doc["day_jumps"]
    if type(raw_jumps) is not list:
        raise validation_failed("day_jumps must be a list")
    day_jumps: list[list[int]] = []
    prev_jd = -1
    prev_js = 0
    for i, item in enumerate(raw_jumps):
        if type(item) is not list or len(item) != 2:
            raise validation_failed(f"day_jumps[{i}] must be [day, seq]")
        jd = _validate_int(item[0], f"day_jumps[{i}][0]", 0, highest_day)
        js = _validate_int(item[1], f"day_jumps[{i}][1]", 1, seq if seq > 0 else 0)
        if jd <= prev_jd or js <= prev_js:
            raise validation_failed(f"day_jumps[{i}] must strictly increase in day and seq")
        prev_jd, prev_js = jd, js
        day_jumps.append([jd, js])

    # Teams
    raw_teams = doc["teams"]
    if type(raw_teams) is not list:
        raise validation_failed("teams must be a list")
    teams: list[str] = []
    team_set: set[str] = set()
    for i, tid in enumerate(raw_teams):
        _validate_id(tid, f"teams[{i}]")
        if tid in team_set:
            raise validation_failed(f"duplicate team_id in export: {tid}")
        team_set.add(tid)
        teams.append(tid)

    # Releases
    raw_releases = doc["releases"]
    if type(raw_releases) is not list:
        raise validation_failed("releases must be a list")
    releases: list[dict[str, Any]] = []
    release_keys: set[tuple[str, str, tuple]] = set()
    for i, item in enumerate(raw_releases):
        if type(item) is not dict:
            raise validation_failed(f"releases[{i}] must be an object")
        rreq = {"ecosystem", "package", "version", "day", "yanked_day", "requires"}
        _check_keys(item, rreq, rreq, f"releases[{i}]")
        eco = _validate_ecosystem(item["ecosystem"], f"releases[{i}].ecosystem")
        pkg = _validate_package(item["package"], f"releases[{i}].package")
        ver = _validate_version(eco, item["version"], f"releases[{i}].version")
        day = _validate_int(item["day"], f"releases[{i}].day", 0, highest_day)
        yanked_day = item["yanked_day"]
        if yanked_day is not None:
            _validate_int(yanked_day, f"releases[{i}].yanked_day", day, highest_day)
        reqs = _validate_requires(eco, pkg, item["requires"], f"releases[{i}].requires")
        vkey = parse_version_order(eco, ver)
        if (eco, pkg, vkey) in release_keys:
            raise validation_failed(f"duplicate release in export: {eco}/{pkg} {ver}")
        release_keys.add((eco, pkg, vkey))
        releases.append({
            "ecosystem": eco,
            "package": pkg,
            "version": ver,
            "day": day,
            "yanked_day": yanked_day,
            "requires": reqs,
        })

    # Deployments
    raw_deps = doc["deployments"]
    if type(raw_deps) is not list:
        raise validation_failed("deployments must be a list")
    deployments: list[dict[str, Any]] = []
    dep_map: dict[str, dict[str, Any]] = {}
    for i, item in enumerate(raw_deps):
        if type(item) is not dict:
            raise validation_failed(f"deployments[{i}] must be an object")
        dreq = {
            "deployment_id",
            "team_id",
            "criticality",
            "windows",
            "packages",
            "last_scan_day",
            "criticality_history",
            "windows_history",
            "scans",
        }
        _check_keys(item, dreq, dreq, f"deployments[{i}]")
        did = _validate_id(item["deployment_id"], f"deployments[{i}].deployment_id")
        if did in dep_map:
            raise validation_failed(f"duplicate deployment_id in export: {did}")
        tid = _validate_id(item["team_id"], f"deployments[{i}].team_id")
        if tid not in team_set:
            raise validation_failed(f"deployments[{i}].team_id not in teams")
        crit = _validate_int(item["criticality"], f"deployments[{i}].criticality", 1, 5)
        windows = _validate_windows(item["windows"], f"deployments[{i}].windows")
        last_scan = item["last_scan_day"]
        if last_scan is not None:
            _validate_int(last_scan, f"deployments[{i}].last_scan_day", 0, highest_day)
        plist = _validate_scan_packages_list(item["packages"], f"deployments[{i}].packages", release_keys)
        if last_scan is None and plist:
            raise validation_failed(f"deployments[{i}] has packages without last_scan_day")

        raw_ch = item["criticality_history"]
        if type(raw_ch) is not list or len(raw_ch) == 0:
            raise validation_failed(f"deployments[{i}].criticality_history must be non-empty")
        crit_hist: list[list[Any]] = []
        prev_pair = (-1, -1)
        for j, entry in enumerate(raw_ch):
            if type(entry) is not list or len(entry) != 3:
                raise validation_failed(f"deployments[{i}].criticality_history[{j}] must be [day, seq, criticality]")
            ed = _validate_int(entry[0], f"criticality_history[{j}][0]", 0, highest_day)
            es = _validate_int(entry[1], f"criticality_history[{j}][1]", 0, seq)
            ec = _validate_int(entry[2], f"criticality_history[{j}][2]", 1, 5)
            if (ed, es) < prev_pair:
                raise validation_failed(f"deployments[{i}].criticality_history must be ordered")
            prev_pair = (ed, es)
            crit_hist.append([ed, es, ec])
        if crit_hist[-1][2] != crit:
            raise validation_failed(f"deployments[{i}].criticality mismatch with history")

        raw_wh = item["windows_history"]
        if type(raw_wh) is not list or len(raw_wh) == 0:
            raise validation_failed(f"deployments[{i}].windows_history must be non-empty")
        win_hist: list[list[Any]] = []
        prev_pair = (-1, -1)
        for j, entry in enumerate(raw_wh):
            if type(entry) is not list or len(entry) != 3:
                raise validation_failed(f"deployments[{i}].windows_history[{j}] must be [day, seq, windows]")
            ed = _validate_int(entry[0], f"windows_history[{j}][0]", 0, highest_day)
            es = _validate_int(entry[1], f"windows_history[{j}][1]", 0, seq)
            ew = _validate_windows(entry[2], f"windows_history[{j}][2]")
            if (ed, es) < prev_pair:
                raise validation_failed(f"deployments[{i}].windows_history must be ordered")
            prev_pair = (ed, es)
            win_hist.append([ed, es, ew])
        if win_hist[-1][2] != windows:
            raise validation_failed(f"deployments[{i}].windows mismatch with history")

        raw_scans = item["scans"]
        if type(raw_scans) is not list:
            raise validation_failed(f"deployments[{i}].scans must be a list")
        scans: list[dict[str, Any]] = []
        prev_pair = (-1, -1)
        for j, entry in enumerate(raw_scans):
            if type(entry) is not dict:
                raise validation_failed(f"deployments[{i}].scans[{j}] must be an object")
            _check_keys(entry, {"day", "seq", "packages"}, {"day", "seq", "packages"}, f"deployments[{i}].scans[{j}]")
            sd = _validate_int(entry["day"], f"scans[{j}].day", 0, highest_day)
            ss = _validate_int(entry["seq"], f"scans[{j}].seq", 0, seq)
            if (sd, ss) < prev_pair:
                raise validation_failed(f"deployments[{i}].scans must be ordered by (day, seq)")
            prev_pair = (sd, ss)
            spkgs = _validate_scan_packages_list(entry["packages"], f"scans[{j}].packages", release_keys)
            scans.append({"day": sd, "seq": ss, "packages": spkgs})
        if (last_scan is None and scans) or (last_scan is not None and (not scans or scans[-1]["day"] != last_scan)):
            raise validation_failed(f"deployments[{i}].last_scan_day mismatch with scans")

        dep_obj = {
            "deployment_id": did,
            "team_id": tid,
            "criticality": crit,
            "windows": windows,
            "packages": plist,
            "last_scan_day": last_scan,
            "criticality_history": crit_hist,
            "windows_history": win_hist,
            "scans": scans,
        }
        dep_map[did] = dep_obj
        deployments.append(dep_obj)

    active_tokens, used_tokens, expected_callers = _validate_tokens_block(doc, team_set, initialized)
    freezes = _validate_freezes_block(doc["freezes"], dep_map, highest_day)

    # Advisories
    raw_advs = doc["advisories"]
    if type(raw_advs) is not list:
        raise validation_failed("advisories must be a list")
    advisories: list[dict[str, Any]] = []
    adv_map: dict[str, dict[str, Any]] = {}
    for i, item in enumerate(raw_advs):
        if type(item) is not dict:
            raise validation_failed(f"advisories[{i}] must be an object")
        areq = {
            "advisory_id",
            "ecosystem",
            "package",
            "ranges",
            "severity",
            "likelihood",
            "published_day",
            "exploited_day",
            "exploited_accepted_seq",
            "amended_day",
            "withdrawn_day",
            "withdrawn_seq",
            "revisions",
        }
        _check_keys(item, areq, areq, f"advisories[{i}]")
        aid = _validate_id(item["advisory_id"], f"advisories[{i}].advisory_id")
        if aid in adv_map:
            raise validation_failed(f"duplicate advisory_id in export: {aid}")
        eco = _validate_ecosystem(item["ecosystem"], f"advisories[{i}].ecosystem")
        pkg = _validate_package(item["package"], f"advisories[{i}].package")
        ranges = _validate_ranges(eco, item["ranges"], f"advisories[{i}].ranges")
        sev = _validate_int(item["severity"], f"advisories[{i}].severity", 0, 100)
        lik = _validate_int(item["likelihood"], f"advisories[{i}].likelihood", 0, 1000)
        pub = _validate_int(item["published_day"], f"advisories[{i}].published_day", 0, highest_day)
        exp_day = item["exploited_day"]
        exp_seq = item["exploited_accepted_seq"]
        if exp_day is None:
            if exp_seq is not None:
                raise validation_failed(f"advisories[{i}].exploited_accepted_seq must be null")
        else:
            _validate_int(exp_day, f"advisories[{i}].exploited_day", pub, highest_day)
            _validate_int(exp_seq, f"advisories[{i}].exploited_accepted_seq", 0, seq)
        am_day = item["amended_day"]
        if am_day is not None:
            _validate_int(am_day, f"advisories[{i}].amended_day", pub, highest_day)
        wd_day = item["withdrawn_day"]
        wd_seq = item["withdrawn_seq"]
        if wd_day is None:
            if wd_seq is not None:
                raise validation_failed(f"advisories[{i}].withdrawn_seq must be null")
        else:
            _validate_int(wd_day, f"advisories[{i}].withdrawn_day", pub, highest_day)
            _validate_int(wd_seq, f"advisories[{i}].withdrawn_seq", 0, seq)

        raw_revs = item["revisions"]
        if type(raw_revs) is not list or len(raw_revs) == 0:
            raise validation_failed(f"advisories[{i}].revisions must be non-empty")
        revs: list[dict[str, Any]] = []
        prev_rp = (-1, -1)
        for j, rev in enumerate(raw_revs):
            if type(rev) is not dict:
                raise validation_failed(f"advisories[{i}].revisions[{j}] must be an object")
            _check_keys(rev, {"day", "seq", "ranges", "severity"}, {"day", "seq", "ranges", "severity"}, f"advisories[{i}].revisions[{j}]")
            rd = _validate_int(rev["day"], f"revisions[{j}].day", pub, highest_day)
            rs = _validate_int(rev["seq"], f"revisions[{j}].seq", 0, seq)
            if (rd, rs) < prev_rp:
                raise validation_failed(f"advisories[{i}].revisions must be ordered")
            prev_rp = (rd, rs)
            rr = _validate_ranges(eco, rev["ranges"], f"revisions[{j}].ranges")
            rsev = _validate_int(rev["severity"], f"revisions[{j}].severity", 0, 100)
            revs.append({"day": rd, "seq": rs, "ranges": rr, "severity": rsev})
        if revs[-1]["severity"] != sev or revs[-1]["ranges"] != ranges:
            raise validation_failed(f"advisories[{i}] current ranges/severity mismatch with last revision")

        adv_obj = {
            "advisory_id": aid,
            "ecosystem": eco,
            "package": pkg,
            "ranges": ranges,
            "severity": sev,
            "likelihood": lik,
            "published_day": pub,
            "exploited_day": exp_day,
            "exploited_accepted_seq": exp_seq,
            "amended_day": am_day,
            "withdrawn_day": wd_day,
            "withdrawn_seq": wd_seq,
            "revisions": revs,
        }
        adv_map[aid] = adv_obj
        advisories.append(adv_obj)

    # Acceptances
    raw_acc = doc["acceptances"]
    if type(raw_acc) is not list:
        raise validation_failed("acceptances must be a list")
    acceptances: list[dict[str, Any]] = []
    for i, item in enumerate(raw_acc):
        if type(item) is not dict:
            raise validation_failed(f"acceptances[{i}] must be an object")
        _check_keys(
            item,
            {"deployment_id", "advisory_id", "from", "until", "accepted_seq"},
            {"deployment_id", "advisory_id", "from", "until", "accepted_seq"},
            f"acceptances[{i}]",
        )
        did = _validate_id(item["deployment_id"], f"acceptances[{i}].deployment_id")
        aid = _validate_id(item["advisory_id"], f"acceptances[{i}].advisory_id")
        if did not in dep_map or aid not in adv_map:
            raise validation_failed(f"acceptances[{i}] references unknown deployment or advisory")
        afrom = _validate_int(item["from"], f"acceptances[{i}].from", 0, highest_day)
        auntil = _validate_int(item["until"], f"acceptances[{i}].until", afrom)
        aseq = _validate_int(item["accepted_seq"], f"acceptances[{i}].accepted_seq", 0, seq)
        acceptances.append({
            "deployment_id": did,
            "advisory_id": aid,
            "from": afrom,
            "until": auntil,
            "accepted_seq": aseq,
        })

    # Imported base (if upgraded from v1/v2/v3 prior to this v4 export)
    raw_ib = doc["imported_base"]
    if type(raw_ib) is not list:
        raise validation_failed("imported_base must be a list")
    if not has_imported_base and raw_ib:
        raise validation_failed("imported_base must be empty when has_imported_base is false")
    imported_base: list[dict[str, Any]] = []
    for i, item in enumerate(raw_ib):
        if type(item) is not dict:
            raise validation_failed(f"imported_base[{i}] must be an object")
        _check_keys(
            item,
            {"deployment_id", "advisory_id", "ecosystem", "package", "opened_day", "closed_day", "version_history"},
            {"deployment_id", "advisory_id", "ecosystem", "package", "opened_day", "closed_day", "version_history"},
            f"imported_base[{i}]",
        )
        did = _validate_id(item["deployment_id"], f"imported_base[{i}].deployment_id")
        aid = _validate_id(item["advisory_id"], f"imported_base[{i}].advisory_id")
        if did not in dep_map or aid not in adv_map:
            raise validation_failed(f"imported_base[{i}] references unknown deployment or advisory")
        eco = _validate_ecosystem(item["ecosystem"], f"imported_base[{i}].ecosystem")
        pkg = _validate_package(item["package"], f"imported_base[{i}].package")
        opened = _validate_int(item["opened_day"], f"imported_base[{i}].opened_day", 0, highest_day)
        closed = item["closed_day"]
        if closed is not None:
            _validate_int(closed, f"imported_base[{i}].closed_day", opened, highest_day)
        raw_vh = item["version_history"]
        if type(raw_vh) is not list or len(raw_vh) == 0:
            raise validation_failed(f"imported_base[{i}].version_history must be non-empty")
        vh: list[list[Any]] = []
        prev_d = -1
        for j, entry in enumerate(raw_vh):
            if type(entry) is not list or len(entry) != 2:
                raise validation_failed(f"imported_base[{i}].version_history[{j}] must be [day, version]")
            vd = _validate_int(entry[0], f"version_history[{j}][0]", opened, highest_day)
            vv = _validate_version(eco, entry[1], f"version_history[{j}][1]")
            if vd <= prev_d:
                raise validation_failed(f"imported_base[{i}].version_history days must strictly increase")
            prev_d = vd
            vh.append([vd, vv])
        imported_base.append({
            "deployment_id": did,
            "advisory_id": aid,
            "ecosystem": eco,
            "package": pkg,
            "opened_day": opened,
            "closed_day": closed,
            "version_history": vh,
        })

    plans = _validate_plans_block(doc["plans"], 4, highest_day)
    idem = _validate_idem_block(doc["idempotency"], expected_callers)

    if not initialized and (
        teams
        or deployments
        or releases
        or used_tokens
        or advisories
        or acceptances
        or plans
        or freezes
        or idem
        or highest_day != 0
        or seq != 0
        or day_jumps
        or imported_base
    ):
        raise validation_failed("uninitialized export cannot contain state")

    return {
        "initialized": initialized,
        "highest_accepted_day": highest_day,
        "min_as_of": min_as_of,
        "min_scan_day": min_scan_day,
        "min_known_day": min_known_day,
        "seq": seq,
        "day_jumps": day_jumps,
        "has_imported_base": has_imported_base,
        "imported_base": imported_base,
        "teams": teams,
        "deployments": deployments,
        "active_tokens": active_tokens,
        "used_tokens": sorted(used_tokens),
        "releases": releases,
        "advisories": advisories,
        "acceptances": acceptances,
        "plans": plans,
        "freezes": freezes,
        "idempotency": idem,
    }


def _validate_tokens_block(
    doc: dict[str, Any], team_set: set[str], initialized: bool
) -> tuple[dict[str, str], set[str], set[str]]:
    raw_used = doc["used_tokens"]
    if type(raw_used) is not list:
        raise validation_failed("used_tokens must be a list")
    used_tokens: set[str] = set()
    for i, tok in enumerate(raw_used):
        _validate_non_empty_str(tok, f"used_tokens[{i}]")
        if tok in used_tokens:
            raise validation_failed(f"duplicate token in used_tokens[{i}]")
        used_tokens.add(tok)

    raw_active = doc["active_tokens"]
    if type(raw_active) is not dict:
        raise validation_failed("active_tokens must be an object")
    active_tokens: dict[str, str] = {}
    callers_seen: set[str] = set()
    expected_callers = ({"feed", "scanner", "ops"} | {f"team:{t}" for t in team_set}) if initialized else set()
    for tok, caller_id in raw_active.items():
        _validate_non_empty_str(tok, "active_tokens key")
        _validate_non_empty_str(caller_id, f"active_tokens[{tok}]")
        if tok not in used_tokens:
            raise validation_failed("active token missing from used_tokens")
        if caller_id not in expected_callers:
            raise validation_failed(f"unexpected caller in active_tokens: {caller_id}")
        if caller_id in callers_seen:
            raise validation_failed(f"duplicate caller in active_tokens: {caller_id}")
        callers_seen.add(caller_id)
        active_tokens[tok] = caller_id
    if callers_seen != expected_callers:
        raise validation_failed("active_tokens does not cover every expected caller")
    return active_tokens, used_tokens, expected_callers


def _validate_freezes_block(raw_freezes: Any, dep_map: dict[str, Any], highest_day: int) -> list[dict[str, Any]]:
    if type(raw_freezes) is not list:
        raise validation_failed("freezes must be a list")
    freezes: list[dict[str, Any]] = []
    for i, item in enumerate(raw_freezes):
        if type(item) is not dict:
            raise validation_failed(f"freezes[{i}] must be an object")
        _check_keys(item, {"deployment_id", "from", "until", "day"}, {"deployment_id", "from", "until", "day"}, f"freezes[{i}]")
        did = _validate_id(item["deployment_id"], f"freezes[{i}].deployment_id")
        if did not in dep_map:
            raise validation_failed(f"freezes[{i}] references unknown deployment_id: {did}")
        fday = _validate_int(item["day"], f"freezes[{i}].day", 0, highest_day)
        ffrom = _validate_int(item["from"], f"freezes[{i}].from", fday)
        funtil = _validate_int(item["until"], f"freezes[{i}].until", ffrom)
        freezes.append({"deployment_id": did, "from": ffrom, "until": funtil, "day": fday})
    return freezes


def _validate_plans_block(raw_plans: Any, version: int, highest_day: int) -> list[dict[str, Any]]:
    if type(raw_plans) is not list:
        raise validation_failed("plans must be a list")
    plans: list[dict[str, Any]] = []
    plan_days: set[int] = set()
    for i, item in enumerate(raw_plans):
        if type(item) is not dict:
            raise validation_failed(f"plans[{i}] must be an object")
        _check_keys(item, {"day", "slots", "upgrades"}, {"day", "slots", "upgrades"}, f"plans[{i}]")
        pday = _validate_int(item["day"], f"plans[{i}].day", 0, highest_day)
        if pday in plan_days:
            raise validation_failed(f"duplicate plan day in export: {pday}")
        pslots = _validate_int(item["slots"], f"plans[{i}].slots", 0, 1000)
        raw_ups = item["upgrades"]
        if type(raw_ups) is not list:
            raise validation_failed(f"plans[{i}].upgrades must be a list")
        ups: list[dict[str, str]] = []
        for j, u in enumerate(raw_ups):
            if type(u) is not dict:
                raise validation_failed(f"plans[{i}].upgrades[{j}] must be an object")
            ureq = {"deployment_id", "package", "version"} if version == 1 else {"deployment_id", "ecosystem", "package", "version"}
            _check_keys(u, ureq, ureq, f"plans[{i}].upgrades[{j}]")
            eco = "plain" if version == 1 else _validate_ecosystem(u["ecosystem"], f"plans[{i}].upgrades[{j}].ecosystem")
            ups.append({
                "deployment_id": _validate_id(u["deployment_id"], f"plans[{i}].upgrades[{j}].deployment_id"),
                "ecosystem": eco,
                "package": _validate_package(u["package"], f"plans[{i}].upgrades[{j}].package"),
                "version": _validate_version(eco, u["version"], f"plans[{i}].upgrades[{j}].version"),
            })
        plan_days.add(pday)
        plans.append({"day": pday, "slots": pslots, "upgrades": ups})
    return plans


def _validate_idem_block(raw_idem: Any, expected_callers: set[str]) -> list[dict[str, Any]]:
    if type(raw_idem) is not list:
        raise validation_failed("idempotency must be a list")
    idem: list[dict[str, Any]] = []
    idem_seen: set[tuple[str, str]] = set()
    for i, item in enumerate(raw_idem):
        if type(item) is not dict:
            raise validation_failed(f"idempotency[{i}] must be an object")
        ireq = {"caller_id", "key", "path", "canonical_body", "status", "response"}
        _check_keys(item, ireq, ireq, f"idempotency[{i}]")
        cid = _validate_non_empty_str(item["caller_id"], f"idempotency[{i}].caller_id")
        if cid not in expected_callers:
            raise validation_failed(f"idempotency[{i}].caller_id unknown: {cid}")
        key = _validate_non_empty_str(item["key"], f"idempotency[{i}].key")
        if len(key) > 200:
            raise validation_failed(f"idempotency[{i}].key too long")
        if (cid, key) in idem_seen:
            raise validation_failed(f"duplicate idempotency record: {cid}/{key}")
        path = _validate_non_empty_str(item["path"], f"idempotency[{i}].path")
        cbody = _validate_non_empty_str(item["canonical_body"], f"idempotency[{i}].canonical_body")
        status = _validate_int(item["status"], f"idempotency[{i}].status", 100, 599)
        resp = item["response"]
        if type(resp) is not dict:
            raise validation_failed(f"idempotency[{i}].response must be an object")
        idem_seen.add((cid, key))
        idem.append({
            "caller_id": cid,
            "key": key,
            "path": path,
            "canonical_body": cbody,
            "status": status,
            "response": resp,
        })
    return idem
