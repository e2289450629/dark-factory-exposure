"""Core Exposure Stage 3 domain service: release requires, via reachability, as_of history, and upgrades."""
from __future__ import annotations

import bisect
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import ApiError, conflict, forbidden, not_found, unauthenticated
from .planner import compute_plan
from .storage import DurableStore
from .validation import (
    canonical_json,
    parse_json_object,
    validate_advisory,
    validate_as_of_only_query,
    validate_change,
    validate_exploited,
    validate_export_document,
    validate_exposures_query,
    validate_freeze,
    validate_idempotency_key,
    validate_plan,
    validate_release,
    validate_reset,
    validate_scan,
    validate_token_rotation,
    validate_yank,
)
from .versions import (
    VersionOrder,
    compile_ranges,
    exposure_weight,
    fix_by_day,
    parse_version_order,
    version_in_compiled_ranges,
)


@dataclass(frozen=True)
class Caller:
    kind: str  # "feed", "scanner", "ops", "team"
    caller_id: str  # "feed", "scanner", "ops", or "team:<team_id>"
    team_id: str | None = None


def _caller_from_id(caller_id: str) -> Caller:
    if caller_id in ("feed", "scanner", "ops"):
        return Caller(kind=caller_id, caller_id=caller_id, team_id=None)
    if caller_id.startswith("team:"):
        return Caller(kind="team", caller_id=caller_id, team_id=caller_id[5:])
    raise ValueError(f"invalid caller_id: {caller_id}")


def _compile_requires(ecosystem: str, requires: list[dict[str, Any]]) -> tuple[tuple[tuple[str, str], tuple[VersionOrder | None, VersionOrder | None]], ...]:
    compiled = []
    for req in requires:
        rng = req["range"]
        intro = parse_version_order(ecosystem, rng["introduced"]) if rng["introduced"] is not None else None
        fixed = parse_version_order(ecosystem, rng["fixed"]) if rng["fixed"] is not None else None
        compiled.append(((ecosystem, req["package"]), (intro, fixed)))
    return tuple(compiled)


def compute_via_map(
    running: dict[tuple[str, str], str],
    releases: dict[tuple[str, str, VersionOrder], dict[str, Any]],
) -> dict[tuple[str, str], list[str]]:
    """Compute top-level package names reaching each running (ecosystem, package) on a deployment."""
    if not running:
        return {}
    edges: dict[tuple[str, str], list[tuple[str, str]]] = {}
    required: set[tuple[str, str]] = set()
    for pkey, ver in running.items():
        eco, pkg = pkey
        vkey = parse_version_order(eco, ver)
        rel = releases.get((eco, pkg, vkey))
        outs: list[tuple[str, str]] = []
        if rel is not None:
            for dep_key, _ in rel["compiled_requires"]:
                if dep_key in running:
                    outs.append(dep_key)
                    required.add(dep_key)
        edges[pkey] = outs

    via_sets: dict[tuple[str, str], set[str]] = {pkey: set() for pkey in running}
    for top in sorted(set(running) - required):
        top_name = top[1]
        seen: set[tuple[str, str]] = set()
        stack = [top]
        while stack:
            node = stack.pop()
            if node not in seen:
                seen.add(node)
                via_sets[node].add(top_name)
                stack.extend(edges[node])
    return {pkey: sorted(names) for pkey, names in via_sets.items()}


def _history_value_at(history: list[tuple[int, Any]], day: int) -> Any:
    """Return the last value in strictly-increasing [(entry_day, value), ...] with entry_day <= day."""
    lo, hi = 0, len(history) - 1
    ans = 0
    while lo <= hi:
        mid = (lo + hi) // 2
        if history[mid][0] <= day:
            ans = mid
            lo = mid + 1
        else:
            hi = mid - 1
    return history[ans][1]


def _scan_at(scan_history: list[tuple[int, dict[tuple[str, str], str]]], day: int) -> tuple[int | None, dict[tuple[str, str], str]]:
    if not scan_history or scan_history[0][0] > day:
        return None, {}
    lo, hi = 0, len(scan_history) - 1
    ans = 0
    while lo <= hi:
        mid = (lo + hi) // 2
        if scan_history[mid][0] <= day:
            ans = mid
            lo = mid + 1
        else:
            hi = mid - 1
    return scan_history[ans][0], scan_history[ans][1]


class ExposureService:
    """Thread-safe, crash-durable Stage 3 Exposure service."""

    def __init__(self, data_dir: str | Path):
        self.store = DurableStore(data_dir)
        self._lock = threading.Lock()
        self._init_empty_state()
        self._recover()

    def close(self) -> None:
        self.store.close()

    def _init_empty_state(self) -> None:
        self.initialized: bool = False
        self.highest_accepted_day: int = 0
        self.min_as_of: int = 0
        self.teams: set[str] = set()
        self.deployments: dict[str, dict[str, Any]] = {}
        self.active_tokens: dict[str, Caller] = {}
        self.caller_to_token: dict[str, str] = {}
        self.used_tokens: set[str] = set()
        # releases: (ecosystem, package, ver_key) -> dict
        self.releases: dict[tuple[str, str, VersionOrder], dict[str, Any]] = {}
        # sorted_releases_by_pkg: (ecosystem, package) -> sorted list of (ver_key, released_spelling)
        self.sorted_releases_by_pkg: dict[tuple[str, str], list[tuple[VersionOrder, str]]] = {}
        # advisories: advisory_id -> dict
        self.advisories: dict[str, dict[str, Any]] = {}
        self.adv_by_pkg: dict[tuple[str, str], list[str]] = {}
        # exposures_by_dep: deployment_id -> {advisory_id -> currently open exposure interval dict}
        self.exposures_by_dep: dict[str, dict[str, dict[str, Any]]] = {}
        # exposure_history_by_dep: deployment_id -> list of all exposure interval dicts (open & closed)
        self.exposure_history_by_dep: dict[str, list[dict[str, Any]]] = {}
        # deps_by_pkg: (ecosystem, package) -> set of deployment_ids currently running package
        self.deps_by_pkg: dict[tuple[str, str], set[str]] = {}
        # freezes
        self.freezes: list[dict[str, Any]] = []
        self.freezes_by_dep: dict[str, list[tuple[int, int]]] = {}
        # plans: day -> plan dict
        self.plans: dict[int, dict[str, Any]] = {}
        # idempotency: (caller_id, key) -> {path, canonical_body, status, response}
        self.idempotency: dict[tuple[str, str], dict[str, Any]] = {}

    def _recover(self) -> None:
        snapshot, records = self.store.load()
        if snapshot is not None:
            self._load_state_dict(snapshot)
        for rec in records:
            op = rec["op"]
            data = rec["data"]
            if op == "idem_only":
                self._record_idem(data["idem"])
            elif op == "release":
                self._apply_release(data["body"])
                self._record_idem(data["idem"])
            elif op == "yank":
                self._apply_yank(data["body"])
                self._record_idem(data["idem"])
            elif op == "freeze":
                self._apply_freeze(data["body"])
                self._record_idem(data["idem"])
            elif op == "advisory":
                self._apply_advisory(data["body"])
                self._record_idem(data["idem"])
            elif op == "exploited":
                self._apply_exploited(data["advisory_id"], data["day"])
                self._record_idem(data["idem"])
            elif op == "scan":
                self._apply_scan(data["deployment_id"], data["body"])
                self._record_idem(data["idem"])
            elif op == "change":
                self._apply_change(data["deployment_id"], data["body"])
                self._record_idem(data["idem"])
            elif op == "token":
                self._apply_token_rotation(data["body"])
                self._record_idem(data["idem"])
            elif op == "plan":
                self._apply_plan(data["plan"])
                self._record_idem(data["idem"])

    def _record_idem(self, idem: dict[str, Any]) -> None:
        self.idempotency[(idem["caller_id"], idem["key"])] = {
            "path": idem["path"],
            "canonical_body": idem["canonical_body"],
            "status": idem["status"],
            "response": idem["response"],
        }

    # ------------------------------------------------------------------
    # Authentication & Authorization (Steps 1 & 2)
    # ------------------------------------------------------------------

    def _authenticate(self, auth_headers: list[str]) -> Caller:
        if len(auth_headers) != 1:
            raise unauthenticated("missing or invalid Authorization header")
        header = auth_headers[0]
        parts = header.split(" ", 1)
        if len(parts) != 2 or parts[0] != "Bearer" or not parts[1]:
            raise unauthenticated("Authorization header must be 'Bearer <token>'")
        caller = self.active_tokens.get(parts[1])
        if caller is None:
            raise unauthenticated("unknown or revoked token")
        return caller

    def _require_role(self, caller: Caller, allowed_kinds: set[str]) -> None:
        if caller.kind not in allowed_kinds:
            raise forbidden(f"caller role '{caller.kind}' cannot access this endpoint")

    # ------------------------------------------------------------------
    # Idempotency Helpers (Step 5)
    # ------------------------------------------------------------------

    def _check_idempotency(
        self, caller: Caller, key: str, path: str, cbody: str
    ) -> tuple[int, dict[str, Any]] | None:
        existing = self.idempotency.get((caller.caller_id, key))
        if existing is None:
            return None
        if existing["path"] != path or existing["canonical_body"] != cbody:
            raise conflict("idempotency_key_reuse", "Idempotency-Key reused with different path or body")
        return existing["status"], existing["response"]

    def _store_refusal_and_enqueue(
        self, caller: Caller, key: str, path: str, cbody: str, err: ApiError
    ) -> tuple[int, dict[str, Any], int]:
        resp = err.to_dict()
        idem = {
            "caller_id": caller.caller_id,
            "key": key,
            "path": path,
            "canonical_body": cbody,
            "status": err.status,
            "response": resp,
        }
        self._record_idem(idem)
        lsn = self.store.enqueue_wal("idem_only", {"idem": idem})
        return err.status, resp, lsn

    # ------------------------------------------------------------------
    # Views
    # ------------------------------------------------------------------

    def _deployment_view(self, dep: dict[str, Any]) -> dict[str, Any]:
        pkgs = [
            {"ecosystem": eco, "package": pkg, "version": ver}
            for (eco, pkg), ver in sorted(dep["packages"].items())
        ]
        return {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": list(dep["windows"]),
            "packages": pkgs,
            "last_scan_day": dep["last_scan_day"],
        }

    def _deployment_view_at(self, dep: dict[str, Any], as_of: int) -> dict[str, Any]:
        crit = _history_value_at(dep["criticality_history"], as_of)
        windows = _history_value_at(dep["windows_history"], as_of)
        last_scan_day, pkgs_map = _scan_at(dep["scan_history"], as_of)
        pkgs = [
            {"ecosystem": eco, "package": pkg, "version": ver}
            for (eco, pkg), ver in sorted(pkgs_map.items())
        ]
        return {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": crit,
            "windows": list(windows),
            "packages": pkgs,
            "last_scan_day": last_scan_day,
        }

    def _advisory_view(self, adv: dict[str, Any]) -> dict[str, Any]:
        return {
            "advisory_id": adv["advisory_id"],
            "ecosystem": adv["ecosystem"],
            "package": adv["package"],
            "ranges": [dict(r) for r in adv["ranges"]],
            "severity": adv["severity"],
            "likelihood": adv["likelihood"],
            "published_day": adv["published_day"],
            "exploited_day": adv["exploited_day"],
        }

    def _live_via_for_dep(self, dep: dict[str, Any]) -> dict[tuple[str, str], list[str]]:
        cached = dep.get("_via_cache")
        if cached is None:
            cached = compute_via_map(dep["packages"], self.releases)
            dep["_via_cache"] = cached
        return cached

    # ------------------------------------------------------------------
    # State Mutation Applicators (used live & during WAL replay)
    # ------------------------------------------------------------------

    def _apply_release(self, body: dict[str, Any]) -> dict[str, Any]:
        eco = body["ecosystem"]
        pkg = body["package"]
        ver = body["version"]
        day = body["day"]
        reqs = [
            {"package": r["package"], "range": dict(r["range"])}
            for r in body.get("requires", ())
        ]
        vkey = parse_version_order(eco, ver)
        self.releases[(eco, pkg, vkey)] = {
            "ecosystem": eco,
            "package": pkg,
            "version": ver,
            "day": day,
            "yanked_day": None,
            "requires": reqs,
            "compiled_requires": _compile_requires(eco, reqs),
            "ver_key": vkey,
        }
        rels = self.sorted_releases_by_pkg.setdefault((eco, pkg), [])
        bisect.insort(rels, (vkey, ver))
        if day > self.highest_accepted_day:
            self.highest_accepted_day = day
        return {
            "release": {
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
                "day": day,
                "requires": [
                    {"package": r["package"], "range": dict(r["range"])}
                    for r in reqs
                ],
            }
        }

    def _apply_yank(self, body: dict[str, Any]) -> dict[str, Any]:
        eco = body["ecosystem"]
        pkg = body["package"]
        ver = body["version"]
        day = body["day"]
        vkey = parse_version_order(eco, ver)
        rel = self.releases[(eco, pkg, vkey)]
        rel["yanked_day"] = day
        if day > self.highest_accepted_day:
            self.highest_accepted_day = day
        return {
            "yank": {
                "ecosystem": eco,
                "package": pkg,
                "version": rel["version"],
                "day": day,
            }
        }

    def _apply_freeze(self, body: dict[str, Any]) -> dict[str, Any]:
        did = body["deployment_id"]
        from_day = body["from"]
        until_day = body["until"]
        day = body["day"]
        rec = {"deployment_id": did, "from": from_day, "until": until_day, "day": day}
        self.freezes.append(rec)
        self.freezes_by_dep.setdefault(did, []).append((from_day, until_day))
        if day > self.highest_accepted_day:
            self.highest_accepted_day = day
        return {"freeze": dict(rec)}

    def _apply_advisory(self, body: dict[str, Any]) -> dict[str, Any]:
        aid = body["advisory_id"]
        eco = body["ecosystem"]
        pkg = body["package"]
        ranges = [dict(r) for r in body["ranges"]]
        compiled = compile_ranges(eco, ranges)
        sev = body["severity"]
        lik = body["likelihood"]
        day = body["day"]

        adv = {
            "advisory_id": aid,
            "ecosystem": eco,
            "package": pkg,
            "ranges": ranges,
            "compiled_ranges": compiled,
            "severity": sev,
            "likelihood": lik,
            "published_day": day,
            "exploited_day": None,
        }
        self.advisories[aid] = adv
        pkg_key = (eco, pkg)
        self.adv_by_pkg.setdefault(pkg_key, []).append(aid)

        fby = fix_by_day(day, sev)
        for dep_id in self.deps_by_pkg.get(pkg_key, ()):
            dep = self.deployments[dep_id]
            ver = dep["packages"][pkg_key]
            if version_in_compiled_ranges(parse_version_order(eco, ver), compiled):
                iv = {
                    "deployment_id": dep_id,
                    "advisory_id": aid,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": ver,
                    "opened_day": day,
                    "fix_by": fby,
                    "closed_day": None,
                    "version_history": [(day, ver)],
                }
                self.exposures_by_dep[dep_id][aid] = iv
                self.exposure_history_by_dep[dep_id].append(iv)

        if day > self.highest_accepted_day:
            self.highest_accepted_day = day
        return {"advisory": self._advisory_view(adv)}

    def _apply_exploited(self, advisory_id: str, day: int) -> dict[str, Any]:
        adv = self.advisories[advisory_id]
        adv["exploited_day"] = day
        if day > self.highest_accepted_day:
            self.highest_accepted_day = day
        return {"advisory": self._advisory_view(adv)}

    def _apply_scan(self, deployment_id: str, body: dict[str, Any]) -> dict[str, Any]:
        dep = self.deployments[deployment_id]
        day = body["day"]
        new_pkgs: dict[tuple[str, str], str] = {
            (item["ecosystem"], item["package"]): item["version"] for item in body["packages"]
        }

        old_pkgs = dep["packages"]
        for pkey in old_pkgs:
            if pkey not in new_pkgs:
                s = self.deps_by_pkg.get(pkey)
                if s is not None:
                    s.discard(deployment_id)
        for pkey in new_pkgs:
            if pkey not in old_pkgs:
                self.deps_by_pkg.setdefault(pkey, set()).add(deployment_id)

        dep["packages"] = new_pkgs
        dep["last_scan_day"] = day
        dep["_via_cache"] = None

        sh = dep["scan_history"]
        if sh and sh[-1][0] == day:
            sh[-1] = (day, dict(new_pkgs))
        else:
            sh.append((day, dict(new_pkgs)))

        # Reconcile exposures & update historical intervals.
        holding: dict[str, tuple[str, str, str]] = {}
        for pkey, ver in new_pkgs.items():
            aids = self.adv_by_pkg.get(pkey)
            if not aids:
                continue
            eco, pkg = pkey
            vkey = parse_version_order(eco, ver)
            for aid in aids:
                adv = self.advisories[aid]
                if version_in_compiled_ranges(vkey, adv["compiled_ranges"]):
                    holding[aid] = (eco, pkg, ver)

        held = self.exposures_by_dep[deployment_id]
        for aid in [a for a in held if a not in holding]:
            iv = held.pop(aid)
            iv["closed_day"] = day
        for aid, (eco, pkg, ver) in holding.items():
            if aid in held:
                iv = held[aid]
                iv["version"] = ver
                vh = iv["version_history"]
                if vh[-1][0] == day:
                    vh[-1] = (day, ver)
                else:
                    vh.append((day, ver))
            else:
                adv = self.advisories[aid]
                iv = {
                    "deployment_id": deployment_id,
                    "advisory_id": aid,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": ver,
                    "opened_day": day,
                    "fix_by": fix_by_day(day, adv["severity"]),
                    "closed_day": None,
                    "version_history": [(day, ver)],
                }
                held[aid] = iv
                self.exposure_history_by_dep[deployment_id].append(iv)

        if day > self.highest_accepted_day:
            self.highest_accepted_day = day
        return {"deployment": self._deployment_view(dep)}

    def _apply_change(self, deployment_id: str, body: dict[str, Any]) -> dict[str, Any]:
        dep = self.deployments[deployment_id]
        day = body["day"]
        if "criticality" in body:
            crit = body["criticality"]
            dep["criticality"] = crit
            ch = dep["criticality_history"]
            if ch[-1][0] == day:
                ch[-1] = (day, crit)
            else:
                ch.append((day, crit))
        if "windows" in body:
            win = list(body["windows"])
            dep["windows"] = win
            dep["windows_set"] = set(win)
            wh = dep["windows_history"]
            if wh[-1][0] == day:
                wh[-1] = (day, list(win))
            else:
                wh.append((day, list(win)))
        if day > self.highest_accepted_day:
            self.highest_accepted_day = day
        return {"deployment": self._deployment_view(dep)}

    def _apply_token_rotation(self, body: dict[str, Any]) -> dict[str, Any]:
        new_tok = body["token"]
        day = body["day"]
        if "role" in body:
            role = body["role"]
            caller_id = role
            resp = {"token": {"role": role, "day": day}}
        else:
            team_id = body["team_id"]
            caller_id = f"team:{team_id}"
            resp = {"token": {"team_id": team_id, "day": day}}

        old_tok = self.caller_to_token.pop(caller_id, None)
        if old_tok is not None:
            self.active_tokens.pop(old_tok, None)

        caller = _caller_from_id(caller_id)
        self.active_tokens[new_tok] = caller
        self.caller_to_token[caller_id] = new_tok
        self.used_tokens.add(new_tok)

        if day > self.highest_accepted_day:
            self.highest_accepted_day = day
        return resp

    def _apply_plan(self, plan_obj: dict[str, Any]) -> dict[str, Any]:
        day = plan_obj["day"]
        self.plans[day] = {
            "day": day,
            "slots": plan_obj["slots"],
            "upgrades": [dict(u) for u in plan_obj["upgrades"]],
        }
        if day > self.highest_accepted_day:
            self.highest_accepted_day = day
        return {"plan": self.plans[day]}

    # ------------------------------------------------------------------
    # State Serialization & Replacement (Reset / Export / Import)
    # ------------------------------------------------------------------

    def _export_state_dict(self) -> dict[str, Any]:
        return {
            "format": "exposure-state",
            "version": 3,
            "initialized": self.initialized,
            "highest_accepted_day": self.highest_accepted_day,
            "min_as_of": self.min_as_of,
            "teams": sorted(self.teams),
            "deployments": [
                {
                    "deployment_id": dep["deployment_id"],
                    "team_id": dep["team_id"],
                    "criticality": dep["criticality"],
                    "windows": list(dep["windows"]),
                    "packages": [
                        {"ecosystem": eco, "package": pkg, "version": ver}
                        for (eco, pkg), ver in sorted(dep["packages"].items())
                    ],
                    "last_scan_day": dep["last_scan_day"],
                    "criticality_history": [[d, c] for d, c in dep["criticality_history"]],
                    "windows_history": [[d, list(w)] for d, w in dep["windows_history"]],
                    "scan_history": [
                        {
                            "day": sd,
                            "packages": [
                                {"ecosystem": eco, "package": pkg, "version": ver}
                                for (eco, pkg), ver in sorted(spkgs.items())
                            ],
                        }
                        for sd, spkgs in dep["scan_history"]
                    ],
                }
                for _, dep in sorted(self.deployments.items())
            ],
            "active_tokens": {tok: c.caller_id for tok, c in sorted(self.active_tokens.items())},
            "used_tokens": sorted(self.used_tokens),
            "releases": [
                {
                    "ecosystem": rel["ecosystem"],
                    "package": rel["package"],
                    "version": rel["version"],
                    "day": rel["day"],
                    "yanked_day": rel["yanked_day"],
                    "requires": [
                        {"package": r["package"], "range": dict(r["range"])}
                        for r in rel["requires"]
                    ],
                }
                for _, rel in sorted(
                    self.releases.items(),
                    key=lambda kv: (kv[1]["ecosystem"], kv[1]["package"], kv[1]["ver_key"]),
                )
            ],
            "advisories": [
                self._advisory_view(adv) for _, adv in sorted(self.advisories.items())
            ],
            "exposures": [
                {
                    "deployment_id": exp["deployment_id"],
                    "advisory_id": exp["advisory_id"],
                    "ecosystem": exp["ecosystem"],
                    "package": exp["package"],
                    "version": exp["version"],
                    "opened_day": exp["opened_day"],
                    "fix_by": exp["fix_by"],
                }
                for dep_id in sorted(self.exposures_by_dep)
                for aid, exp in sorted(self.exposures_by_dep[dep_id].items())
            ],
            "exposure_history": [
                {
                    "deployment_id": iv["deployment_id"],
                    "advisory_id": iv["advisory_id"],
                    "ecosystem": iv["ecosystem"],
                    "package": iv["package"],
                    "opened_day": iv["opened_day"],
                    "fix_by": iv["fix_by"],
                    "closed_day": iv["closed_day"],
                    "version_history": [[vd, vv] for vd, vv in iv["version_history"]],
                }
                for dep_id in sorted(self.exposure_history_by_dep)
                for iv in self.exposure_history_by_dep[dep_id]
            ],
            "plans": [
                {
                    "day": p["day"],
                    "slots": p["slots"],
                    "upgrades": [dict(u) for u in p["upgrades"]],
                }
                for _, p in sorted(self.plans.items())
            ],
            "freezes": [dict(f) for f in self.freezes],
            "idempotency": [
                {
                    "caller_id": cid,
                    "key": key,
                    "path": rec["path"],
                    "canonical_body": rec["canonical_body"],
                    "status": rec["status"],
                    "response": rec["response"],
                }
                for (cid, key), rec in sorted(self.idempotency.items())
            ],
        }

    def _load_state_dict(self, state: dict[str, Any]) -> None:
        self._init_empty_state()
        self.initialized = bool(state["initialized"])
        self.highest_accepted_day = int(state["highest_accepted_day"])
        self.min_as_of = int(state.get("min_as_of", 0))
        self.teams = set(state["teams"])

        for rel in state["releases"]:
            eco = rel.get("ecosystem", "plain")
            pkg = rel["package"]
            ver = rel["version"]
            day = rel["day"]
            yanked_day = rel.get("yanked_day")
            reqs = [
                {"package": r["package"], "range": dict(r["range"])}
                for r in rel.get("requires", ())
            ]
            vkey = parse_version_order(eco, ver)
            self.releases[(eco, pkg, vkey)] = {
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
                "day": day,
                "yanked_day": yanked_day,
                "requires": reqs,
                "compiled_requires": _compile_requires(eco, reqs),
                "ver_key": vkey,
            }
            self.sorted_releases_by_pkg.setdefault((eco, pkg), []).append((vkey, ver))
        for rels in self.sorted_releases_by_pkg.values():
            rels.sort()

        for dep in state["deployments"]:
            did = dep["deployment_id"]
            raw_pkgs = dep["packages"]
            pkgs: dict[tuple[str, str], str] = {}
            if type(raw_pkgs) is dict:
                for p, v in raw_pkgs.items():
                    pkgs[("plain", p)] = v
            else:
                for item in raw_pkgs:
                    pkgs[(item["ecosystem"], item["package"])] = item["version"]

            crit_hist = [(int(d), int(c)) for d, c in dep.get("criticality_history", [[self.min_as_of, dep["criticality"]]])]
            win_hist = [(int(d), list(w)) for d, w in dep.get("windows_history", [[self.min_as_of, list(dep["windows"])]])]
            scan_hist: list[tuple[int, dict[tuple[str, str], str]]] = []
            for entry in dep.get("scan_history", ()):
                spkgs = {(p["ecosystem"], p["package"]): p["version"] for p in entry["packages"]}
                scan_hist.append((int(entry["day"]), spkgs))

            self.deployments[did] = {
                "deployment_id": did,
                "team_id": dep["team_id"],
                "criticality": dep["criticality"],
                "windows": list(dep["windows"]),
                "windows_set": set(dep["windows"]),
                "packages": pkgs,
                "last_scan_day": dep["last_scan_day"],
                "criticality_history": crit_hist,
                "windows_history": win_hist,
                "scan_history": scan_hist,
                "_via_cache": None,
            }
            self.exposures_by_dep[did] = {}
            self.exposure_history_by_dep[did] = []
            self.freezes_by_dep[did] = []
            for pkey in pkgs:
                self.deps_by_pkg.setdefault(pkey, set()).add(did)

        self.used_tokens = set(state["used_tokens"])
        for tok, caller_id in state["active_tokens"].items():
            caller = _caller_from_id(caller_id)
            self.active_tokens[tok] = caller
            self.caller_to_token[caller_id] = tok

        for adv in state["advisories"]:
            aid = adv["advisory_id"]
            eco = adv.get("ecosystem", "plain")
            ranges = [dict(r) for r in adv["ranges"]]
            self.advisories[aid] = {
                "advisory_id": aid,
                "ecosystem": eco,
                "package": adv["package"],
                "ranges": ranges,
                "compiled_ranges": compile_ranges(eco, ranges),
                "severity": adv["severity"],
                "likelihood": adv["likelihood"],
                "published_day": adv["published_day"],
                "exploited_day": adv["exploited_day"],
            }
            self.adv_by_pkg.setdefault((eco, adv["package"]), []).append(aid)

        raw_eh = state.get("exposure_history")
        if raw_eh is not None:
            for item in raw_eh:
                did = item["deployment_id"]
                aid = item["advisory_id"]
                vh = [(int(vd), vv) for vd, vv in item["version_history"]]
                iv = {
                    "deployment_id": did,
                    "advisory_id": aid,
                    "ecosystem": item["ecosystem"],
                    "package": item["package"],
                    "version": vh[-1][1],
                    "opened_day": item["opened_day"],
                    "fix_by": item["fix_by"],
                    "closed_day": item["closed_day"],
                    "version_history": vh,
                }
                self.exposure_history_by_dep[did].append(iv)
                if iv["closed_day"] is None:
                    self.exposures_by_dep[did][aid] = iv
        else:
            for exp in state["exposures"]:
                did = exp["deployment_id"]
                aid = exp["advisory_id"]
                iv = {
                    "deployment_id": did,
                    "advisory_id": aid,
                    "ecosystem": exp.get("ecosystem", "plain"),
                    "package": exp["package"],
                    "version": exp["version"],
                    "opened_day": exp["opened_day"],
                    "fix_by": exp["fix_by"],
                    "closed_day": None,
                    "version_history": [(exp["opened_day"], exp["version"])],
                }
                self.exposure_history_by_dep[did].append(iv)
                self.exposures_by_dep[did][aid] = iv

        for p in state["plans"]:
            self.plans[p["day"]] = {
                "day": p["day"],
                "slots": p["slots"],
                "upgrades": [
                    {
                        "deployment_id": u["deployment_id"],
                        "ecosystem": u.get("ecosystem", "plain"),
                        "package": u["package"],
                        "version": u["version"],
                    }
                    for u in p["upgrades"]
                ],
            }

        for f in state.get("freezes", ()):
            rec = {
                "deployment_id": f["deployment_id"],
                "from": f["from"],
                "until": f["until"],
                "day": f["day"],
            }
            self.freezes.append(rec)
            self.freezes_by_dep.setdefault(rec["deployment_id"], []).append((rec["from"], rec["until"]))

        for item in state["idempotency"]:
            self._record_idem(item)

    # ------------------------------------------------------------------
    # Public HTTP Endpoint Handlers
    # ------------------------------------------------------------------

    def handle_health(self) -> tuple[int, dict[str, Any]]:
        return 200, {"status": "ok"}

    def handle_reset(self, raw_body: bytes) -> tuple[int, dict[str, Any] | None]:
        parsed = parse_json_object(raw_body)
        validated = validate_reset(parsed)
        with self._lock:
            self._init_empty_state()
            self.initialized = True
            self.highest_accepted_day = 0
            self.min_as_of = 0

            for role, tok_key in (("feed", "feed_token"), ("scanner", "scanner_token"), ("ops", "ops_token")):
                tok = validated[tok_key]
                caller = _caller_from_id(role)
                self.active_tokens[tok] = caller
                self.caller_to_token[role] = tok
                self.used_tokens.add(tok)

            for t in validated["teams"]:
                tid = t["team_id"]
                tok = t["token"]
                self.teams.add(tid)
                cid = f"team:{tid}"
                caller = _caller_from_id(cid)
                self.active_tokens[tok] = caller
                self.caller_to_token[cid] = tok
                self.used_tokens.add(tok)

            for d in validated["deployments"]:
                did = d["deployment_id"]
                self.deployments[did] = {
                    "deployment_id": did,
                    "team_id": d["team_id"],
                    "criticality": d["criticality"],
                    "windows": list(d["windows"]),
                    "windows_set": set(d["windows"]),
                    "packages": {},
                    "last_scan_day": None,
                    "criticality_history": [(0, d["criticality"])],
                    "windows_history": [(0, list(d["windows"]))],
                    "scan_history": [],
                    "_via_cache": None,
                }
                self.exposures_by_dep[did] = {}
                self.exposure_history_by_dep[did] = []
                self.freezes_by_dep[did] = []

            self.store.save_snapshot_and_reset_wal(self._export_state_dict())
        return 204, None

    def handle_export(self) -> tuple[int, dict[str, Any]]:
        with self._lock:
            doc = self._export_state_dict()
            lsn = self.store.current_lsn
        self.store.sync(lsn)
        return 200, doc

    def handle_import(self, raw_body: bytes) -> tuple[int, dict[str, Any] | None]:
        parsed = parse_json_object(raw_body)
        validated = validate_export_document(parsed)
        with self._lock:
            self._load_state_dict(validated)
            self.store.save_snapshot_and_reset_wal(self._export_state_dict())
        return 204, None

    def handle_post_tokens(
        self, auth_headers: list[str], idem_headers: list[str], raw_body: bytes
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, {"ops"})
            key = validate_idempotency_key(idem_headers)
            parsed = parse_json_object(raw_body)
            body = validate_token_rotation(parsed)
            cbody = canonical_json(parsed)

            replay = self._check_idempotency(caller, key, "/tokens", cbody)
            if replay is not None:
                status, resp = replay
                lsn = self.store.current_lsn
            elif body["day"] < self.highest_accepted_day:
                err = conflict("stale_time", f"day {body['day']} is earlier than highest accepted day {self.highest_accepted_day}")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, "/tokens", cbody, err)
            elif "team_id" in body and body["team_id"] not in self.teams:
                err = not_found(f"unknown team_id: {body['team_id']}")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, "/tokens", cbody, err)
            elif body["token"] in self.used_tokens:
                err = conflict("token_taken", "token is already held or has been held")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, "/tokens", cbody, err)
            else:
                resp = self._apply_token_rotation(body)
                status = 200
                idem = {
                    "caller_id": caller.caller_id,
                    "key": key,
                    "path": "/tokens",
                    "canonical_body": cbody,
                    "status": status,
                    "response": resp,
                }
                self._record_idem(idem)
                lsn = self.store.enqueue_wal("token", {"body": body, "idem": idem})
        self.store.sync(lsn)
        return status, resp

    def handle_post_releases(
        self, auth_headers: list[str], idem_headers: list[str], raw_body: bytes
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, {"feed"})
            key = validate_idempotency_key(idem_headers)
            parsed = parse_json_object(raw_body)
            body = validate_release(parsed)
            cbody = canonical_json(parsed)

            replay = self._check_idempotency(caller, key, "/releases", cbody)
            if replay is not None:
                status, resp = replay
                lsn = self.store.current_lsn
            elif body["day"] < self.highest_accepted_day:
                err = conflict("stale_time", f"day {body['day']} is earlier than highest accepted day {self.highest_accepted_day}")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, "/releases", cbody, err)
            else:
                vkey = parse_version_order(body["ecosystem"], body["version"])
                if (body["ecosystem"], body["package"], vkey) in self.releases:
                    err = conflict(
                        "already_released",
                        f"{body['ecosystem']}/{body['package']} {body['version']} is already released",
                    )
                    status, resp, lsn = self._store_refusal_and_enqueue(caller, key, "/releases", cbody, err)
                else:
                    resp = self._apply_release(body)
                    status = 201
                    idem = {
                        "caller_id": caller.caller_id,
                        "key": key,
                        "path": "/releases",
                        "canonical_body": cbody,
                        "status": status,
                        "response": resp,
                    }
                    self._record_idem(idem)
                    lsn = self.store.enqueue_wal("release", {"body": body, "idem": idem})
        self.store.sync(lsn)
        return status, resp

    def handle_post_yanks(
        self, auth_headers: list[str], idem_headers: list[str], raw_body: bytes
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, {"feed"})
            key = validate_idempotency_key(idem_headers)
            parsed = parse_json_object(raw_body)
            body = validate_yank(parsed)
            cbody = canonical_json(parsed)

            replay = self._check_idempotency(caller, key, "/yanks", cbody)
            if replay is not None:
                status, resp = replay
                lsn = self.store.current_lsn
            elif body["day"] < self.highest_accepted_day:
                err = conflict("stale_time", f"day {body['day']} is earlier than highest accepted day {self.highest_accepted_day}")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, "/yanks", cbody, err)
            else:
                vkey = parse_version_order(body["ecosystem"], body["version"])
                rel = self.releases.get((body["ecosystem"], body["package"], vkey))
                if rel is None:
                    err = conflict(
                        "unknown_release",
                        f"unreleased package version: {body['ecosystem']}/{body['package']} {body['version']}",
                    )
                    status, resp, lsn = self._store_refusal_and_enqueue(caller, key, "/yanks", cbody, err)
                elif rel["yanked_day"] is not None:
                    err = conflict(
                        "already_yanked",
                        f"{body['ecosystem']}/{body['package']} {rel['version']} is already yanked",
                    )
                    status, resp, lsn = self._store_refusal_and_enqueue(caller, key, "/yanks", cbody, err)
                else:
                    resp = self._apply_yank(body)
                    status = 200
                    idem = {
                        "caller_id": caller.caller_id,
                        "key": key,
                        "path": "/yanks",
                        "canonical_body": cbody,
                        "status": status,
                        "response": resp,
                    }
                    self._record_idem(idem)
                    lsn = self.store.enqueue_wal("yank", {"body": body, "idem": idem})
        self.store.sync(lsn)
        return status, resp

    def handle_post_freezes(
        self, auth_headers: list[str], idem_headers: list[str], raw_body: bytes
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, {"ops", "team"})
            key = validate_idempotency_key(idem_headers)
            parsed = parse_json_object(raw_body)
            body = validate_freeze(parsed)
            cbody = canonical_json(parsed)

            replay = self._check_idempotency(caller, key, "/freezes", cbody)
            if replay is not None:
                status, resp = replay
                lsn = self.store.current_lsn
            elif body["day"] < self.highest_accepted_day:
                err = conflict("stale_time", f"day {body['day']} is earlier than highest accepted day {self.highest_accepted_day}")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, "/freezes", cbody, err)
            else:
                dep = self.deployments.get(body["deployment_id"])
                if dep is None or (caller.kind == "team" and dep["team_id"] != caller.team_id):
                    err = not_found(f"unknown deployment_id: {body['deployment_id']}")
                    status, resp, lsn = self._store_refusal_and_enqueue(caller, key, "/freezes", cbody, err)
                else:
                    resp = self._apply_freeze(body)
                    status = 201
                    idem = {
                        "caller_id": caller.caller_id,
                        "key": key,
                        "path": "/freezes",
                        "canonical_body": cbody,
                        "status": status,
                        "response": resp,
                    }
                    self._record_idem(idem)
                    lsn = self.store.enqueue_wal("freeze", {"body": body, "idem": idem})
        self.store.sync(lsn)
        return status, resp

    def handle_post_advisories(
        self, auth_headers: list[str], idem_headers: list[str], raw_body: bytes
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, {"feed"})
            key = validate_idempotency_key(idem_headers)
            parsed = parse_json_object(raw_body)
            body = validate_advisory(parsed)
            cbody = canonical_json(parsed)

            replay = self._check_idempotency(caller, key, "/advisories", cbody)
            if replay is not None:
                status, resp = replay
                lsn = self.store.current_lsn
            elif body["day"] < self.highest_accepted_day:
                err = conflict("stale_time", f"day {body['day']} is earlier than highest accepted day {self.highest_accepted_day}")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, "/advisories", cbody, err)
            elif body["advisory_id"] in self.advisories:
                err = conflict("already_exists", f"advisory {body['advisory_id']} already exists")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, "/advisories", cbody, err)
            else:
                resp = self._apply_advisory(body)
                status = 201
                idem = {
                    "caller_id": caller.caller_id,
                    "key": key,
                    "path": "/advisories",
                    "canonical_body": cbody,
                    "status": status,
                    "response": resp,
                }
                self._record_idem(idem)
                lsn = self.store.enqueue_wal("advisory", {"body": body, "idem": idem})
        self.store.sync(lsn)
        return status, resp

    def handle_post_advisory_exploited(
        self, advisory_id: str, auth_headers: list[str], idem_headers: list[str], raw_body: bytes
    ) -> tuple[int, dict[str, Any]]:
        path = f"/advisories/{advisory_id}/exploited"
        with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, {"feed"})
            if advisory_id not in self.advisories:
                raise not_found(f"unknown advisory_id: {advisory_id}")
            key = validate_idempotency_key(idem_headers)
            parsed = parse_json_object(raw_body)
            body = validate_exploited(parsed)
            cbody = canonical_json(parsed)

            replay = self._check_idempotency(caller, key, path, cbody)
            if replay is not None:
                status, resp = replay
                lsn = self.store.current_lsn
            elif body["day"] < self.highest_accepted_day:
                err = conflict("stale_time", f"day {body['day']} is earlier than highest accepted day {self.highest_accepted_day}")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, path, cbody, err)
            elif self.advisories[advisory_id]["exploited_day"] is not None:
                err = conflict("already_exploited", f"advisory {advisory_id} is already flagged exploited")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, path, cbody, err)
            else:
                resp = self._apply_exploited(advisory_id, body["day"])
                status = 200
                idem = {
                    "caller_id": caller.caller_id,
                    "key": key,
                    "path": path,
                    "canonical_body": cbody,
                    "status": status,
                    "response": resp,
                }
                self._record_idem(idem)
                lsn = self.store.enqueue_wal(
                    "exploited", {"advisory_id": advisory_id, "day": body["day"], "idem": idem}
                )
        self.store.sync(lsn)
        return status, resp

    def handle_get_advisory(self, advisory_id: str, auth_headers: list[str]) -> tuple[int, dict[str, Any]]:
        with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, {"ops"})
            adv = self.advisories.get(advisory_id)
            if adv is None:
                raise not_found(f"unknown advisory_id: {advisory_id}")
            resp = {"advisory": self._advisory_view(adv)}
            lsn = self.store.current_lsn
        self.store.sync(lsn)
        return 200, resp

    def handle_post_scan(
        self, deployment_id: str, auth_headers: list[str], idem_headers: list[str], raw_body: bytes
    ) -> tuple[int, dict[str, Any]]:
        path = f"/deployments/{deployment_id}/scans"
        with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, {"scanner"})
            if deployment_id not in self.deployments:
                raise not_found(f"unknown deployment_id: {deployment_id}")
            key = validate_idempotency_key(idem_headers)
            parsed = parse_json_object(raw_body)
            body = validate_scan(parsed)
            cbody = canonical_json(parsed)

            replay = self._check_idempotency(caller, key, path, cbody)
            if replay is not None:
                status, resp = replay
                lsn = self.store.current_lsn
            elif body["day"] < self.highest_accepted_day:
                err = conflict("stale_time", f"day {body['day']} is earlier than highest accepted day {self.highest_accepted_day}")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, path, cbody, err)
            else:
                unknown = None
                for p in body["packages"]:
                    vkey = parse_version_order(p["ecosystem"], p["version"])
                    if (p["ecosystem"], p["package"], vkey) not in self.releases:
                        unknown = (p["ecosystem"], p["package"], p["version"])
                        break
                if unknown is not None:
                    err = conflict("unknown_release", f"unreleased package version: {unknown[0]}/{unknown[1]} {unknown[2]}")
                    status, resp, lsn = self._store_refusal_and_enqueue(caller, key, path, cbody, err)
                else:
                    resp = self._apply_scan(deployment_id, body)
                    status = 200
                    idem = {
                        "caller_id": caller.caller_id,
                        "key": key,
                        "path": path,
                        "canonical_body": cbody,
                        "status": status,
                        "response": resp,
                    }
                    self._record_idem(idem)
                    lsn = self.store.enqueue_wal(
                        "scan", {"deployment_id": deployment_id, "body": body, "idem": idem}
                    )
        self.store.sync(lsn)
        return status, resp

    def handle_get_deployment(
        self, deployment_id: str, auth_headers: list[str], query_items: list[tuple[str, str]]
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, {"ops", "team"})
            dep = self.deployments.get(deployment_id)
            if dep is None or (caller.kind == "team" and dep["team_id"] != caller.team_id):
                raise not_found(f"unknown deployment_id: {deployment_id}")
            as_of = validate_as_of_only_query(query_items, self.min_as_of, self.highest_accepted_day)
            if as_of is None:
                resp = {"deployment": self._deployment_view(dep)}
            else:
                resp = {"deployment": self._deployment_view_at(dep, as_of)}
            lsn = self.store.current_lsn
        self.store.sync(lsn)
        return 200, resp

    def handle_post_change(
        self, deployment_id: str, auth_headers: list[str], idem_headers: list[str], raw_body: bytes
    ) -> tuple[int, dict[str, Any]]:
        path = f"/deployments/{deployment_id}/changes"
        with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, {"ops"})
            if deployment_id not in self.deployments:
                raise not_found(f"unknown deployment_id: {deployment_id}")
            key = validate_idempotency_key(idem_headers)
            parsed = parse_json_object(raw_body)
            body = validate_change(parsed)
            cbody = canonical_json(parsed)

            replay = self._check_idempotency(caller, key, path, cbody)
            if replay is not None:
                status, resp = replay
                lsn = self.store.current_lsn
            elif body["day"] < self.highest_accepted_day:
                err = conflict("stale_time", f"day {body['day']} is earlier than highest accepted day {self.highest_accepted_day}")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, path, cbody, err)
            else:
                resp = self._apply_change(deployment_id, body)
                status = 200
                idem = {
                    "caller_id": caller.caller_id,
                    "key": key,
                    "path": path,
                    "canonical_body": cbody,
                    "status": status,
                    "response": resp,
                }
                self._record_idem(idem)
                lsn = self.store.enqueue_wal(
                    "change", {"deployment_id": deployment_id, "body": body, "idem": idem}
                )
        self.store.sync(lsn)
        return status, resp

    def handle_get_exposures(
        self, auth_headers: list[str], query_items: list[tuple[str, str]]
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, {"ops", "team"})
            params = validate_exposures_query(query_items, self.min_as_of, self.highest_accepted_day)
            filter_dep = params["deployment_id"]
            filter_eco = params["ecosystem"]
            limit = params["limit"]
            after = params["after"]
            as_of = params["as_of"]

            if filter_dep is not None:
                dep = self.deployments.get(filter_dep)
                if dep is None or (caller.kind == "team" and dep["team_id"] != caller.team_id):
                    raise not_found(f"unknown deployment_id: {filter_dep}")
                dep_ids = [filter_dep]
            elif caller.kind == "team":
                dep_ids = sorted(
                    did for did, dep in self.deployments.items() if dep["team_id"] == caller.team_id
                )
            else:
                dep_ids = sorted(self.deployments.keys())

            rows: list[dict[str, Any]] = []
            has_more = False

            if as_of is None:
                cur_day = self.highest_accepted_day
                for dep_id in dep_ids:
                    if after is not None and dep_id < after[0]:
                        continue
                    held = self.exposures_by_dep.get(dep_id)
                    if not held:
                        continue
                    via_map: dict[tuple[str, str], list[str]] | None = None
                    for aid in sorted(held.keys()):
                        if after is not None and (dep_id, aid) <= after:
                            continue
                        exp = held[aid]
                        if filter_eco is not None and exp["ecosystem"] != filter_eco:
                            continue
                        if len(rows) >= limit:
                            has_more = True
                            break
                        if via_map is None:
                            via_map = self._live_via_for_dep(self.deployments[dep_id])
                        adv = self.advisories[aid]
                        rows.append({
                            "deployment_id": dep_id,
                            "advisory_id": aid,
                            "ecosystem": exp["ecosystem"],
                            "package": exp["package"],
                            "version": exp["version"],
                            "via": list(via_map.get((exp["ecosystem"], exp["package"]), ())),
                            "opened_day": exp["opened_day"],
                            "fix_by": exp["fix_by"],
                            "exploited": adv["exploited_day"] is not None,
                            "overdue": cur_day > exp["fix_by"],
                        })
                    if has_more:
                        break
            else:
                for dep_id in dep_ids:
                    if after is not None and dep_id < after[0]:
                        continue
                    hist = self.exposure_history_by_dep.get(dep_id)
                    if not hist:
                        continue
                    active_on_dep: dict[str, dict[str, Any]] = {}
                    for iv in hist:
                        if iv["opened_day"] <= as_of and (iv["closed_day"] is None or iv["closed_day"] > as_of):
                            if filter_eco is not None and iv["ecosystem"] != filter_eco:
                                continue
                            active_on_dep[iv["advisory_id"]] = iv
                    if not active_on_dep:
                        continue
                    via_map = None
                    for aid in sorted(active_on_dep.keys()):
                        if after is not None and (dep_id, aid) <= after:
                            continue
                        if len(rows) >= limit:
                            has_more = True
                            break
                        if via_map is None:
                            _, pkgs_at = _scan_at(self.deployments[dep_id]["scan_history"], as_of)
                            via_map = compute_via_map(pkgs_at, self.releases)
                        iv = active_on_dep[aid]
                        adv = self.advisories[aid]
                        ver_at = _history_value_at(iv["version_history"], as_of)
                        rows.append({
                            "deployment_id": dep_id,
                            "advisory_id": aid,
                            "ecosystem": iv["ecosystem"],
                            "package": iv["package"],
                            "version": ver_at,
                            "via": list(via_map.get((iv["ecosystem"], iv["package"]), ())),
                            "opened_day": iv["opened_day"],
                            "fix_by": iv["fix_by"],
                            "exploited": adv["exploited_day"] is not None and adv["exploited_day"] <= as_of,
                            "overdue": as_of > iv["fix_by"],
                        })
                    if has_more:
                        break

            resp = {"exposures": rows, "has_more": has_more}
            lsn = self.store.current_lsn
        self.store.sync(lsn)
        return 200, resp

    def handle_post_plans(
        self, auth_headers: list[str], idem_headers: list[str], raw_body: bytes
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, {"ops"})
            key = validate_idempotency_key(idem_headers)
            parsed = parse_json_object(raw_body)
            body = validate_plan(parsed)
            cbody = canonical_json(parsed)

            replay = self._check_idempotency(caller, key, "/plans", cbody)
            if replay is not None:
                status, resp = replay
                lsn = self.store.current_lsn
            elif body["day"] < self.highest_accepted_day:
                err = conflict("stale_time", f"day {body['day']} is earlier than highest accepted day {self.highest_accepted_day}")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, "/plans", cbody, err)
            elif body["day"] in self.plans:
                err = conflict("already_planned", f"a plan already exists for day {body['day']}")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, "/plans", cbody, err)
            else:
                upgrades = compute_plan(
                    day=body["day"],
                    slots=body["slots"],
                    deployments=self.deployments,
                    sorted_releases_by_pkg=self.sorted_releases_by_pkg,
                    releases=self.releases,
                    advisories=self.advisories,
                    adv_by_pkg=self.adv_by_pkg,
                    exposures_by_dep=self.exposures_by_dep,
                    freezes_by_dep=self.freezes_by_dep,
                    deps_by_pkg=self.deps_by_pkg,
                )
                plan_obj = {"day": body["day"], "slots": body["slots"], "upgrades": upgrades}
                resp = self._apply_plan(plan_obj)
                status = 201
                idem = {
                    "caller_id": caller.caller_id,
                    "key": key,
                    "path": "/plans",
                    "canonical_body": cbody,
                    "status": status,
                    "response": resp,
                }
                self._record_idem(idem)
                lsn = self.store.enqueue_wal("plan", {"plan": plan_obj, "idem": idem})
        self.store.sync(lsn)
        return status, resp

    def handle_get_summary(
        self, auth_headers: list[str], query_items: list[tuple[str, str]]
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, {"ops"})
            as_of = validate_as_of_only_query(query_items, self.min_as_of, self.highest_accepted_day)

            open_count = 0
            overdue_count = 0
            exploited_count = 0
            risk = 0

            if as_of is None:
                cur_day = self.highest_accepted_day
                for dep_id, held in self.exposures_by_dep.items():
                    if not held:
                        continue
                    crit = self.deployments[dep_id]["criticality"]
                    for aid, exp in held.items():
                        adv = self.advisories[aid]
                        open_count += 1
                        is_overdue = cur_day > exp["fix_by"]
                        is_exploited = adv["exploited_day"] is not None
                        if is_overdue:
                            overdue_count += 1
                        if is_exploited:
                            exploited_count += 1
                        risk += exposure_weight(
                            crit,
                            adv["severity"],
                            adv["exploited_day"] is not None and adv["exploited_day"] <= cur_day,
                            is_overdue,
                        )
                target_day = cur_day
            else:
                target_day = as_of
                for dep_id, hist in self.exposure_history_by_dep.items():
                    if not hist:
                        continue
                    crit: int | None = None
                    for iv in hist:
                        if iv["opened_day"] <= as_of and (iv["closed_day"] is None or iv["closed_day"] > as_of):
                            if crit is None:
                                crit = _history_value_at(self.deployments[dep_id]["criticality_history"], as_of)
                            adv = self.advisories[iv["advisory_id"]]
                            open_count += 1
                            is_overdue = as_of > iv["fix_by"]
                            is_exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= as_of
                            if is_overdue:
                                overdue_count += 1
                            if is_exploited:
                                exploited_count += 1
                            risk += exposure_weight(crit, adv["severity"], is_exploited, is_overdue)

            resp = {
                "day": target_day,
                "open_exposures": open_count,
                "overdue": overdue_count,
                "exploited_open": exploited_count,
                "risk": risk,
            }
            lsn = self.store.current_lsn
        self.store.sync(lsn)
        return 200, resp
