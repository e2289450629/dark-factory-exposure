"""Strict JSON parsing, canonical serialization, and Stage 2 request/query/export validators."""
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
    _check_keys(body, {"ecosystem", "package", "version", "day"}, {"package", "version", "day"}, "release body")
    eco = _validate_optional_ecosystem(body)
    return {
        "ecosystem": eco,
        "package": _validate_package(body["package"], "package"),
        "version": _validate_version(eco, body["version"], "version"),
        "day": _validate_int(body["day"], "day", 0),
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


def validate_exploited(body: dict[str, Any]) -> dict[str, Any]:
    _check_keys(body, {"day"}, {"day"}, "exploited body")
    return {"day": _validate_int(body["day"], "day", 0)}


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


def validate_exposures_query(query_items: list[tuple[str, str]]) -> dict[str, Any]:
    allowed = {"deployment_id", "ecosystem", "limit", "after"}
    seen: dict[str, str] = {}
    for k, v in query_items:
        if k not in allowed:
            raise validation_failed(f"unexpected query parameter: {k}")
        if k in seen:
            raise validation_failed(f"duplicate query parameter: {k}")
        seen[k] = v

    ecosystem: str | None = None
    if "ecosystem" in seen:
        ecosystem = _validate_ecosystem(seen["ecosystem"], "ecosystem")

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

    deployment_id: str | None = seen.get("deployment_id")
    return {"deployment_id": deployment_id, "ecosystem": ecosystem, "limit": limit, "after": after}


def validate_export_document(doc: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize a Stage 1 (version 1) or Stage 2 (version 2) export document."""
    if doc.get("format") != "exposure-state":
        raise validation_failed("invalid export format marker")
    version = doc.get("version")
    if type(version) is not int or version not in (1, 2):
        raise validation_failed("unsupported export version")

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
    req = base_req if version == 1 else (base_req | {"freezes"})
    _check_keys(doc, req, req, "export document")

    initialized = _validate_bool(doc["initialized"], "initialized")
    highest_day = _validate_int(doc["highest_accepted_day"], "highest_accepted_day", 0)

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
        else:
            rreq = {"ecosystem", "package", "version", "day", "yanked_day"}
            _check_keys(item, rreq, rreq, f"releases[{i}]")
            eco = _validate_ecosystem(item["ecosystem"], f"releases[{i}].ecosystem")
            yanked_day = item["yanked_day"]
        pkg = _validate_package(item["package"], f"releases[{i}].package")
        ver = _validate_version(eco, item["version"], f"releases[{i}].version")
        day = _validate_int(item["day"], f"releases[{i}].day", 0, highest_day)
        if yanked_day is not None:
            _validate_int(yanked_day, f"releases[{i}].yanked_day", day, highest_day)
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
            if type(raw_pkgs) is not list:
                raise validation_failed(f"deployments[{i}].packages must be a list")
            for j, pitem in enumerate(raw_pkgs):
                if type(pitem) is not dict:
                    raise validation_failed(f"deployments[{i}].packages[{j}] must be an object")
                _check_keys(
                    pitem,
                    {"ecosystem", "package", "version"},
                    {"ecosystem", "package", "version"},
                    f"deployments[{i}].packages[{j}]",
                )
                eco = _validate_ecosystem(pitem["ecosystem"], f"deployments[{i}].packages[{j}].ecosystem")
                p = _validate_package(pitem["package"], f"deployments[{i}].packages[{j}].package")
                v = _validate_version(eco, pitem["version"], f"deployments[{i}].packages[{j}].version")
                if (eco, p) in pkgs:
                    raise validation_failed(f"duplicate package in deployments[{i}].packages: {eco}/{p}")
                vkey = parse_version_order(eco, v)
                if (eco, p, vkey) not in release_keys:
                    raise validation_failed(f"deployments[{i}] runs unreleased {eco}/{p} {v}")
                pkgs[(eco, p)] = v

        if last_scan is None and pkgs:
            raise validation_failed(f"deployments[{i}] has packages without last_scan_day")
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
        }
        dep_map[did] = dep_obj
        deployments.append(dep_obj)

    # Tokens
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

    # Freezes (Stage 2 only; empty for Stage 1 upgrades)
    freezes: list[dict[str, Any]] = []
    if version == 2:
        raw_freezes = doc["freezes"]
        if type(raw_freezes) is not list:
            raise validation_failed("freezes must be a list")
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
        if version == 2:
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
        }
        adv_map[aid] = adv_obj
        adv_by_pkg.setdefault((eco, pkg), []).append((aid, compiled))
        advisories.append(adv_obj)

    # Exposures
    raw_exps = doc["exposures"]
    if type(raw_exps) is not list:
        raise validation_failed("exposures must be a list")
    exposures: list[dict[str, Any]] = []
    exp_seen: set[tuple[str, str]] = set()
    for i, item in enumerate(raw_exps):
        if type(item) is not dict:
            raise validation_failed(f"exposures[{i}] must be an object")
        ereq = {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by"}
        if version == 2:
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

    # Verify completeness of exposures against Rule 2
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

    # Plans
    raw_plans = doc["plans"]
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

    # Idempotency records — preserve status, canonical_body, and response verbatim across upgrades!
    raw_idem = doc["idempotency"]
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

    return {
        "initialized": initialized,
        "highest_accepted_day": highest_day,
        "teams": teams,
        "deployments": [
            {
                "deployment_id": d["deployment_id"],
                "team_id": d["team_id"],
                "criticality": d["criticality"],
                "windows": d["windows"],
                "packages": d["packages"],
                "last_scan_day": d["last_scan_day"],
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
            }
            for a in advisories
        ],
        "exposures": exposures,
        "plans": plans,
        "freezes": freezes,
        "idempotency": idem,
    }
