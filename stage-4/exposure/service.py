"""Core Exposure Stage 4 domain service: revisions, withdrawals, late exploits/scans, bitemporal queries, acceptances."""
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
    validate_acceptance,
    validate_advisory,
    validate_amendment,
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
    validate_summary_query,
    validate_token_rotation,
    validate_withdrawal,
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


def _compile_requires(
    ecosystem: str, requires: list[dict[str, Any]]
) -> tuple[tuple[tuple[str, str], tuple[VersionOrder | None, VersionOrder | None]], ...]:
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


def _history_value_at(history: list[tuple[int, int, Any]], day: int, max_seq: int) -> Any:
    """Return the last value in ordered [(entry_day, entry_seq, value), ...] with entry_day <= day and entry_seq <= max_seq."""
    for ed, es, val in reversed(history):
        if ed <= day and es <= max_seq:
            return val
    return history[0][2]


def _version_history_at(vh: list[tuple[int, str]], day: int) -> str:
    for vd, vv in reversed(vh):
        if vd <= day:
            return vv
    return vh[0][1]


def _scan_at(
    scans: list[tuple[int, int, dict[tuple[str, str], str]]], day: int, max_seq: int
) -> tuple[int | None, dict[tuple[str, str], str]]:
    """Return (last_scan_day, packages) for the latest scan by (day, seq) with scan.day <= day and scan.seq <= max_seq."""
    for sd, sseq, spkgs in reversed(scans):
        if sd <= day and sseq <= max_seq:
            return sd, spkgs
    return None, {}


def _advisory_covering_at(adv: dict[str, Any], at_day: int, at_seq: int) -> tuple[tuple, int] | None:
    """Return (compiled_ranges, severity) for advisory at moment (at_day, at_seq), or None."""
    wd = adv["withdrawn_day"]
    if wd is not None and (wd, adv["withdrawn_seq"]) <= (at_day, at_seq):
        return None
    for rd, rseq, _, compiled, sev in reversed(adv["revisions"]):
        if (rd, rseq) <= (at_day, at_seq):
            return compiled, sev
    return None


def _advisory_severity_at(adv: dict[str, Any], day_read: int, max_seq: int) -> int:
    """Return advisory's severity at the end of day_read given requests up to max_seq."""
    for rd, rseq, _, _, sev in reversed(adv["revisions"]):
        if rd <= day_read and rseq <= max_seq:
            return sev
    return adv["revisions"][0][4]


class ExposureService:
    """Thread-safe, crash-durable Stage 4 Exposure service."""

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
        self.min_scan_day: int = 0
        self.min_known_day: int = 0
        self.seq: int = 0
        self.day_jumps: list[tuple[int, int]] = []  # [(new_highest_day, seq)]
        self.has_imported_base: bool = False
        self.imported_base_by_dep: dict[str, list[dict[str, Any]]] = {}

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
        # acceptances
        self.acceptances: list[dict[str, Any]] = []
        self.acceptances_by_pair: dict[tuple[str, str], list[tuple[int, int, int]]] = {}
        # plans: day -> plan dict
        self.plans: dict[int, dict[str, Any]] = {}
        # idempotency: (caller_id, key) -> {path, canonical_body, status, response}
        self.idempotency: dict[tuple[str, str], dict[str, Any]] = {}

    def _advance_seq(self, day: int) -> int:
        self.seq += 1
        if day > self.highest_accepted_day:
            self.highest_accepted_day = day
            self.day_jumps.append((day, self.seq))
        return self.seq

    def _cutoff_seq_for_known(self, known: int) -> int:
        for jump_day, jump_seq in self.day_jumps:
            if jump_day > known:
                return jump_seq - 1
        return self.seq

    def _accepted_until(self, deployment_id: str, advisory_id: str, day_read: int, max_seq: int) -> int | None:
        accs = self.acceptances_by_pair.get((deployment_id, advisory_id))
        if not accs:
            return None
        best: int | None = None
        for afrom, auntil, aseq in accs:
            if aseq <= max_seq and afrom <= day_read <= auntil:
                if best is None or auntil > best:
                    best = auntil
        return best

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
            elif op == "acceptance":
                self._apply_acceptance(data["body"])
                self._record_idem(data["idem"])
            elif op == "advisory":
                self._apply_advisory(data["body"])
                self._record_idem(data["idem"])
            elif op == "amendment":
                self._apply_amendment(data["advisory_id"], data["body"])
                self._record_idem(data["idem"])
            elif op == "withdrawal":
                self._apply_withdrawal(data["advisory_id"], data["day"])
                self._record_idem(data["idem"])
            elif op == "exploited":
                self._apply_exploited(data["advisory_id"], data["day"], data.get("since"))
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
    # Views & Moment Replay Engine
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
        crit = _history_value_at(dep["criticality_history"], as_of, self.seq)
        windows = _history_value_at(dep["windows_history"], as_of, self.seq)
        last_scan_day, pkgs_map = _scan_at(dep["scans"], as_of, self.seq)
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
            "amended_day": adv["amended_day"],
            "withdrawn_day": adv["withdrawn_day"],
        }

    def _live_via_for_dep(self, dep: dict[str, Any]) -> dict[tuple[str, str], list[str]]:
        cached = dep.get("_via_cache")
        if cached is None:
            cached = compute_via_map(dep["packages"], self.releases)
            dep["_via_cache"] = cached
        return cached

    def _replay_deployment_exposures(
        self,
        deployment_id: str,
        max_seq: int | None = None,
        max_day: int | None = None,
    ) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
        """Exact moment-ordered (day, seq) exposure replay for a single deployment."""
        dep = self.deployments[deployment_id]
        held: dict[str, dict[str, Any]] = {}
        made: list[dict[str, Any]] = []
        running: dict[tuple[str, str], str] = {}

        if self.has_imported_base:
            min_seq_exclusive = 0
            # Seed running packages from the last pre-import scan (seq == 0).
            for sd, sseq, spkgs in dep["scans"]:
                if sseq == 0:
                    running = dict(spkgs)
            # Deep-copy pre-import exposure intervals.
            for base_iv in self.imported_base_by_dep.get(deployment_id, ()):
                iv = {
                    "deployment_id": deployment_id,
                    "advisory_id": base_iv["advisory_id"],
                    "ecosystem": base_iv["ecosystem"],
                    "package": base_iv["package"],
                    "version": base_iv["version_history"][-1][1],
                    "opened_day": base_iv["opened_day"],
                    "closed_day": base_iv["closed_day"],
                    "version_history": list(base_iv["version_history"]),
                }
                made.append(iv)
                if iv["closed_day"] is None:
                    held[iv["advisory_id"]] = iv
        else:
            min_seq_exclusive = -1

        moments: list[tuple[int, int, int, Any]] = []
        for sd, sseq, spkgs in dep["scans"]:
            if sseq <= min_seq_exclusive:
                continue
            if max_seq is not None and sseq > max_seq:
                continue
            if max_day is not None and sd > max_day:
                continue
            moments.append((sd, sseq, 0, spkgs))

        seen_advs: set[str] = set()
        for pkey in dep["ever_ran_pkgs"]:
            for aid in self.adv_by_pkg.get(pkey, ()):
                if aid in seen_advs:
                    continue
                seen_advs.add(aid)
                adv = self.advisories[aid]
                for rd, rseq, _, _, _ in adv["revisions"]:
                    if rseq <= min_seq_exclusive:
                        continue
                    if max_seq is not None and rseq > max_seq:
                        continue
                    if max_day is not None and rd > max_day:
                        continue
                    moments.append((rd, rseq, 1, aid))
                wd = adv["withdrawn_day"]
                if wd is not None:
                    wseq = adv["withdrawn_seq"]
                    if (
                        wseq > min_seq_exclusive
                        and (max_seq is None or wseq <= max_seq)
                        and (max_day is None or wd <= max_day)
                    ):
                        moments.append((wd, wseq, 1, aid))

        moments.sort(key=lambda m: (m[0], m[1]))

        for m_day, m_seq, kind, payload in moments:
            if kind == 0:
                running = payload
                check: set[str] | tuple[str, ...] = {
                    aid for pkey in running for aid in self.adv_by_pkg.get(pkey, ())
                } | set(held.keys())
            else:
                if not running and not held:
                    continue
                check = (payload,)

            for aid in check:
                adv = self.advisories[aid]
                pkey = (adv["ecosystem"], adv["package"])
                ver = running.get(pkey)
                cov = _advisory_covering_at(adv, m_day, m_seq)
                iv = held.get(aid)
                if ver is None or cov is None or not version_in_compiled_ranges(parse_version_order(pkey[0], ver), cov[0]):
                    if iv is not None:
                        iv["closed_day"] = m_day
                        del held[aid]
                    continue
                if iv is None:
                    iv = {
                        "deployment_id": deployment_id,
                        "advisory_id": aid,
                        "ecosystem": pkey[0],
                        "package": pkey[1],
                        "version": ver,
                        "opened_day": m_day,
                        "closed_day": None,
                        "version_history": [(m_day, ver)],
                    }
                    held[aid] = iv
                    made.append(iv)
                else:
                    iv["version"] = ver
                    vh = iv["version_history"]
                    if vh[-1][0] == m_day:
                        vh[-1] = (m_day, ver)
                    else:
                        vh.append((m_day, ver))

        return held, made

    def _deployment_history_at_known(self, deployment_id: str, as_of: int, cutoff_seq: int) -> list[dict[str, Any]]:
        """Return exposure history for deployment_id as known at cutoff_seq up to as_of."""
        if cutoff_seq >= self.seq:
            return self.exposure_history_by_dep.get(deployment_id, [])
        dep = self.deployments[deployment_id]
        # Only a late scan dated <= as_of accepted after cutoff_seq can alter exposure intervals at as_of!
        needs_replay = False
        for sd, sseq, _ in dep["scans"]:
            if sd <= as_of and sseq > cutoff_seq:
                needs_replay = True
                break
        if not needs_replay:
            return self.exposure_history_by_dep.get(deployment_id, [])
        _, made = self._replay_deployment_exposures(deployment_id, max_seq=cutoff_seq, max_day=as_of)
        return made

    # ------------------------------------------------------------------
    # State Mutation Applicators (used live & during WAL replay)
    # ------------------------------------------------------------------

    def _apply_release(self, body: dict[str, Any]) -> dict[str, Any]:
        eco = body["ecosystem"]
        pkg = body["package"]
        ver = body["version"]
        day = body["day"]
        self._advance_seq(day)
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
        self._advance_seq(day)
        vkey = parse_version_order(eco, ver)
        rel = self.releases[(eco, pkg, vkey)]
        rel["yanked_day"] = day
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
        self._advance_seq(day)
        rec = {"deployment_id": did, "from": from_day, "until": until_day, "day": day}
        self.freezes.append(rec)
        self.freezes_by_dep.setdefault(did, []).append((from_day, until_day))
        return {"freeze": dict(rec)}

    def _apply_acceptance(self, body: dict[str, Any]) -> dict[str, Any]:
        did = body["deployment_id"]
        aid = body["advisory_id"]
        day = body["day"]
        until_day = body["until"]
        seq = self._advance_seq(day)
        rec = {
            "deployment_id": did,
            "advisory_id": aid,
            "from": day,
            "until": until_day,
            "accepted_seq": seq,
        }
        self.acceptances.append(rec)
        self.acceptances_by_pair.setdefault((did, aid), []).append((day, until_day, seq))
        return {
            "acceptance": {
                "deployment_id": did,
                "advisory_id": aid,
                "from": day,
                "until": until_day,
            }
        }

    def _apply_advisory(self, body: dict[str, Any]) -> dict[str, Any]:
        aid = body["advisory_id"]
        eco = body["ecosystem"]
        pkg = body["package"]
        ranges = [dict(r) for r in body["ranges"]]
        compiled = compile_ranges(eco, ranges)
        sev = body["severity"]
        lik = body["likelihood"]
        day = body["day"]
        seq = self._advance_seq(day)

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
            "exploited_accepted_seq": None,
            "amended_day": None,
            "withdrawn_day": None,
            "withdrawn_seq": None,
            "revisions": [(day, seq, [dict(r) for r in ranges], compiled, sev)],
        }
        self.advisories[aid] = adv
        pkg_key = (eco, pkg)
        self.adv_by_pkg.setdefault(pkg_key, []).append(aid)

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
                    "closed_day": None,
                    "version_history": [(day, ver)],
                }
                self.exposures_by_dep[dep_id][aid] = iv
                self.exposure_history_by_dep[dep_id].append(iv)

        return {"advisory": self._advisory_view(adv)}

    def _apply_amendment(self, advisory_id: str, body: dict[str, Any]) -> dict[str, Any]:
        adv = self.advisories[advisory_id]
        day = body["day"]
        seq = self._advance_seq(day)
        eco = adv["ecosystem"]
        pkg = adv["package"]
        pkg_key = (eco, pkg)

        ranges_changed = "ranges" in body
        if ranges_changed:
            new_ranges = [dict(r) for r in body["ranges"]]
            new_compiled = compile_ranges(eco, new_ranges)
            adv["ranges"] = new_ranges
            adv["compiled_ranges"] = new_compiled
        if "severity" in body:
            adv["severity"] = body["severity"]
        adv["amended_day"] = day
        adv["revisions"].append((day, seq, [dict(r) for r in adv["ranges"]], adv["compiled_ranges"], adv["severity"]))

        if ranges_changed:
            compiled = adv["compiled_ranges"]
            for dep_id in self.deps_by_pkg.get(pkg_key, ()):
                dep = self.deployments[dep_id]
                ver = dep["packages"][pkg_key]
                held = self.exposures_by_dep[dep_id]
                inside_now = version_in_compiled_ranges(parse_version_order(eco, ver), compiled)
                if inside_now:
                    if advisory_id not in held:
                        iv = {
                            "deployment_id": dep_id,
                            "advisory_id": advisory_id,
                            "ecosystem": eco,
                            "package": pkg,
                            "version": ver,
                            "opened_day": day,
                            "closed_day": None,
                            "version_history": [(day, ver)],
                        }
                        held[advisory_id] = iv
                        self.exposure_history_by_dep[dep_id].append(iv)
                else:
                    if advisory_id in held:
                        iv = held.pop(advisory_id)
                        iv["closed_day"] = day

        return {"advisory": self._advisory_view(adv)}

    def _apply_withdrawal(self, advisory_id: str, day: int) -> dict[str, Any]:
        adv = self.advisories[advisory_id]
        seq = self._advance_seq(day)
        adv["withdrawn_day"] = day
        adv["withdrawn_seq"] = seq
        pkg_key = (adv["ecosystem"], adv["package"])

        for dep_id in self.deps_by_pkg.get(pkg_key, ()):
            held = self.exposures_by_dep[dep_id]
            if advisory_id in held:
                iv = held.pop(advisory_id)
                iv["closed_day"] = day

        return {"advisory": self._advisory_view(adv)}

    def _apply_exploited(self, advisory_id: str, day: int, since: int | None = None) -> dict[str, Any]:
        adv = self.advisories[advisory_id]
        seq = self._advance_seq(day)
        adv["exploited_day"] = since if since is not None else day
        adv["exploited_accepted_seq"] = seq
        return {"advisory": self._advisory_view(adv)}

    def _apply_scan(self, deployment_id: str, body: dict[str, Any]) -> dict[str, Any]:
        dep = self.deployments[deployment_id]
        day = body["day"]
        prev_highest = self.highest_accepted_day
        seq = self._advance_seq(day)
        new_pkgs: dict[tuple[str, str], str] = {
            (item["ecosystem"], item["package"]): item["version"] for item in body["packages"]
        }

        dep["ever_ran_pkgs"].update(new_pkgs.keys())
        scans = dep["scans"]
        entry = (day, seq, new_pkgs)
        if not scans or (day, seq) > (scans[-1][0], scans[-1][1]):
            scans.append(entry)
            is_newest_for_dep = True
        else:
            # Insert maintaining (day, seq) order.
            idx = len(scans)
            while idx > 0 and (scans[idx - 1][0], scans[idx - 1][1]) > (day, seq):
                idx -= 1
            scans.insert(idx, entry)
            is_newest_for_dep = idx == len(scans) - 1

        if is_newest_for_dep:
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

        if day < prev_highest:
            # Late scan: exact moment-ordered rebuild for this single deployment.
            held, made = self._replay_deployment_exposures(deployment_id)
            self.exposures_by_dep[deployment_id] = held
            self.exposure_history_by_dep[deployment_id] = made
        else:
            # In-order scan: fast O(|running|) incremental reconciliation.
            holding: dict[str, tuple[str, str, str]] = {}
            for pkey, ver in new_pkgs.items():
                aids = self.adv_by_pkg.get(pkey)
                if not aids:
                    continue
                eco, pkg = pkey
                vkey = parse_version_order(eco, ver)
                for aid in aids:
                    adv = self.advisories[aid]
                    if adv["withdrawn_day"] is not None:
                        continue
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
                    iv = {
                        "deployment_id": deployment_id,
                        "advisory_id": aid,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": ver,
                        "opened_day": day,
                        "closed_day": None,
                        "version_history": [(day, ver)],
                    }
                    held[aid] = iv
                    self.exposure_history_by_dep[deployment_id].append(iv)

        return {"deployment": self._deployment_view(dep)}

    def _apply_change(self, deployment_id: str, body: dict[str, Any]) -> dict[str, Any]:
        dep = self.deployments[deployment_id]
        day = body["day"]
        seq = self._advance_seq(day)
        if "criticality" in body:
            crit = body["criticality"]
            dep["criticality"] = crit
            dep["criticality_history"].append((day, seq, crit))
        if "windows" in body:
            win = list(body["windows"])
            dep["windows"] = win
            dep["windows_set"] = set(win)
            dep["windows_history"].append((day, seq, list(win)))
        return {"deployment": self._deployment_view(dep)}

    def _apply_token_rotation(self, body: dict[str, Any]) -> dict[str, Any]:
        new_tok = body["token"]
        day = body["day"]
        self._advance_seq(day)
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
        return resp

    def _apply_plan(self, plan_obj: dict[str, Any]) -> dict[str, Any]:
        day = plan_obj["day"]
        self._advance_seq(day)
        self.plans[day] = {
            "day": day,
            "slots": plan_obj["slots"],
            "upgrades": [dict(u) for u in plan_obj["upgrades"]],
        }
        return {"plan": self.plans[day]}

    # ------------------------------------------------------------------
    # State Serialization & Replacement (Reset / Export / Import)
    # ------------------------------------------------------------------

    def _export_state_dict(self) -> dict[str, Any]:
        return {
            "format": "exposure-state",
            "version": 4,
            "initialized": self.initialized,
            "highest_accepted_day": self.highest_accepted_day,
            "min_as_of": self.min_as_of,
            "min_scan_day": self.min_scan_day,
            "min_known_day": self.min_known_day,
            "seq": self.seq,
            "day_jumps": [[d, s] for d, s in self.day_jumps],
            "has_imported_base": self.has_imported_base,
            "imported_base": [
                {
                    "deployment_id": iv["deployment_id"],
                    "advisory_id": iv["advisory_id"],
                    "ecosystem": iv["ecosystem"],
                    "package": iv["package"],
                    "opened_day": iv["opened_day"],
                    "closed_day": iv["closed_day"],
                    "version_history": [[vd, vv] for vd, vv in iv["version_history"]],
                }
                for dep_id in sorted(self.imported_base_by_dep)
                for iv in self.imported_base_by_dep[dep_id]
            ],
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
                    "criticality_history": [[d, s, c] for d, s, c in dep["criticality_history"]],
                    "windows_history": [[d, s, list(w)] for d, s, w in dep["windows_history"]],
                    "scans": [
                        {
                            "day": sd,
                            "seq": sseq,
                            "packages": [
                                {"ecosystem": eco, "package": pkg, "version": ver}
                                for (eco, pkg), ver in sorted(spkgs.items())
                            ],
                        }
                        for sd, sseq, spkgs in dep["scans"]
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
                {
                    "advisory_id": adv["advisory_id"],
                    "ecosystem": adv["ecosystem"],
                    "package": adv["package"],
                    "ranges": [dict(r) for r in adv["ranges"]],
                    "severity": adv["severity"],
                    "likelihood": adv["likelihood"],
                    "published_day": adv["published_day"],
                    "exploited_day": adv["exploited_day"],
                    "exploited_accepted_seq": adv["exploited_accepted_seq"],
                    "amended_day": adv["amended_day"],
                    "withdrawn_day": adv["withdrawn_day"],
                    "withdrawn_seq": adv["withdrawn_seq"],
                    "revisions": [
                        {
                            "day": rd,
                            "seq": rseq,
                            "ranges": [dict(r) for r in rr],
                            "severity": rsev,
                        }
                        for rd, rseq, rr, _, rsev in adv["revisions"]
                    ],
                }
                for _, adv in sorted(self.advisories.items())
            ],
            "acceptances": [dict(a) for a in self.acceptances],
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
        self.min_scan_day = int(state.get("min_scan_day", 0))
        self.min_known_day = int(state.get("min_known_day", 0))
        self.seq = int(state.get("seq", 0))
        self.day_jumps = [(int(d), int(s)) for d, s in state.get("day_jumps", ())]
        self.has_imported_base = bool(state.get("has_imported_base", False))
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
            pkgs: dict[tuple[str, str], str] = {
                (item["ecosystem"], item["package"]): item["version"]
                for item in dep["packages"]
            }
            crit_hist = [(int(d), int(s), int(c)) for d, s, c in dep["criticality_history"]]
            win_hist = [(int(d), int(s), list(w)) for d, s, w in dep["windows_history"]]
            scans: list[tuple[int, int, dict[tuple[str, str], str]]] = []
            ever_ran: set[tuple[str, str]] = set(pkgs.keys())
            for entry in dep["scans"]:
                spkgs = {(p["ecosystem"], p["package"]): p["version"] for p in entry["packages"]}
                scans.append((int(entry["day"]), int(entry["seq"]), spkgs))
                ever_ran.update(spkgs.keys())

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
                "scans": scans,
                "ever_ran_pkgs": ever_ran,
                "_via_cache": None,
            }
            self.exposures_by_dep[did] = {}
            self.exposure_history_by_dep[did] = []
            self.imported_base_by_dep[did] = []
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
            eco = adv["ecosystem"]
            ranges = [dict(r) for r in adv["ranges"]]
            revs = [
                (
                    int(r["day"]),
                    int(r["seq"]),
                    [dict(rng) for rng in r["ranges"]],
                    compile_ranges(eco, r["ranges"]),
                    int(r["severity"]),
                )
                for r in adv["revisions"]
            ]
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
                "exploited_accepted_seq": adv["exploited_accepted_seq"],
                "amended_day": adv["amended_day"],
                "withdrawn_day": adv["withdrawn_day"],
                "withdrawn_seq": adv["withdrawn_seq"],
                "revisions": revs,
            }
            self.adv_by_pkg.setdefault((eco, adv["package"]), []).append(aid)

        for ib in state.get("imported_base", ()):
            did = ib["deployment_id"]
            vh = [(int(vd), vv) for vd, vv in ib["version_history"]]
            self.imported_base_by_dep[did].append({
                "deployment_id": did,
                "advisory_id": ib["advisory_id"],
                "ecosystem": ib["ecosystem"],
                "package": ib["package"],
                "opened_day": int(ib["opened_day"]),
                "closed_day": ib["closed_day"],
                "version_history": vh,
            })
            self.deployments[did]["ever_ran_pkgs"].add((ib["ecosystem"], ib["package"]))

        for acc in state.get("acceptances", ()):
            rec = {
                "deployment_id": acc["deployment_id"],
                "advisory_id": acc["advisory_id"],
                "from": int(acc["from"]),
                "until": int(acc["until"]),
                "accepted_seq": int(acc["accepted_seq"]),
            }
            self.acceptances.append(rec)
            self.acceptances_by_pair.setdefault((rec["deployment_id"], rec["advisory_id"]), []).append(
                (rec["from"], rec["until"], rec["accepted_seq"])
            )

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

        # Reconstruct exact exposure intervals for every deployment.
        for did in self.deployments:
            held, made = self._replay_deployment_exposures(did)
            self.exposures_by_dep[did] = held
            self.exposure_history_by_dep[did] = made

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
            self.min_scan_day = 0
            self.min_known_day = 0
            self.seq = 0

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
                    "criticality_history": [(0, 0, d["criticality"])],
                    "windows_history": [(0, 0, list(d["windows"]))],
                    "scans": [],
                    "ever_ran_pkgs": set(),
                    "_via_cache": None,
                }
                self.exposures_by_dep[did] = {}
                self.exposure_history_by_dep[did] = []
                self.imported_base_by_dep[did] = []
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

    def handle_post_acceptances(
        self, auth_headers: list[str], idem_headers: list[str], raw_body: bytes
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, {"ops", "team"})
            key = validate_idempotency_key(idem_headers)
            parsed = parse_json_object(raw_body)
            body = validate_acceptance(parsed)
            cbody = canonical_json(parsed)

            replay = self._check_idempotency(caller, key, "/acceptances", cbody)
            if replay is not None:
                status, resp = replay
                lsn = self.store.current_lsn
            elif body["day"] < self.highest_accepted_day:
                err = conflict("stale_time", f"day {body['day']} is earlier than highest accepted day {self.highest_accepted_day}")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, "/acceptances", cbody, err)
            else:
                dep = self.deployments.get(body["deployment_id"])
                if dep is None or (caller.kind == "team" and dep["team_id"] != caller.team_id):
                    err = not_found(f"unknown deployment_id: {body['deployment_id']}")
                    status, resp, lsn = self._store_refusal_and_enqueue(caller, key, "/acceptances", cbody, err)
                elif body["advisory_id"] not in self.exposures_by_dep[body["deployment_id"]]:
                    err = conflict(
                        "not_exposed",
                        f"deployment {body['deployment_id']} has no open exposure to {body['advisory_id']}",
                    )
                    status, resp, lsn = self._store_refusal_and_enqueue(caller, key, "/acceptances", cbody, err)
                else:
                    resp = self._apply_acceptance(body)
                    status = 201
                    idem = {
                        "caller_id": caller.caller_id,
                        "key": key,
                        "path": "/acceptances",
                        "canonical_body": cbody,
                        "status": status,
                        "response": resp,
                    }
                    self._record_idem(idem)
                    lsn = self.store.enqueue_wal("acceptance", {"body": body, "idem": idem})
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

    def handle_post_advisory_amendment(
        self, advisory_id: str, auth_headers: list[str], idem_headers: list[str], raw_body: bytes
    ) -> tuple[int, dict[str, Any]]:
        path = f"/advisories/{advisory_id}/amendments"
        with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, {"feed"})
            adv = self.advisories.get(advisory_id)
            if adv is None:
                raise not_found(f"unknown advisory_id: {advisory_id}")
            key = validate_idempotency_key(idem_headers)
            parsed = parse_json_object(raw_body)
            body = validate_amendment(parsed, adv["ecosystem"])
            cbody = canonical_json(parsed)

            replay = self._check_idempotency(caller, key, path, cbody)
            if replay is not None:
                status, resp = replay
                lsn = self.store.current_lsn
            elif body["day"] < self.highest_accepted_day:
                err = conflict("stale_time", f"day {body['day']} is earlier than highest accepted day {self.highest_accepted_day}")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, path, cbody, err)
            elif adv["withdrawn_day"] is not None:
                err = conflict("withdrawn", f"advisory {advisory_id} has been withdrawn")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, path, cbody, err)
            else:
                resp = self._apply_amendment(advisory_id, body)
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
                    "amendment", {"advisory_id": advisory_id, "body": body, "idem": idem}
                )
        self.store.sync(lsn)
        return status, resp

    def handle_post_advisory_withdrawal(
        self, advisory_id: str, auth_headers: list[str], idem_headers: list[str], raw_body: bytes
    ) -> tuple[int, dict[str, Any]]:
        path = f"/advisories/{advisory_id}/withdrawal"
        with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, {"feed"})
            adv = self.advisories.get(advisory_id)
            if adv is None:
                raise not_found(f"unknown advisory_id: {advisory_id}")
            key = validate_idempotency_key(idem_headers)
            parsed = parse_json_object(raw_body)
            body = validate_withdrawal(parsed)
            cbody = canonical_json(parsed)

            replay = self._check_idempotency(caller, key, path, cbody)
            if replay is not None:
                status, resp = replay
                lsn = self.store.current_lsn
            elif body["day"] < self.highest_accepted_day:
                err = conflict("stale_time", f"day {body['day']} is earlier than highest accepted day {self.highest_accepted_day}")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, path, cbody, err)
            elif adv["withdrawn_day"] is not None:
                err = conflict("withdrawn", f"advisory {advisory_id} has already been withdrawn")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, path, cbody, err)
            else:
                resp = self._apply_withdrawal(advisory_id, body["day"])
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
                    "withdrawal", {"advisory_id": advisory_id, "day": body["day"], "idem": idem}
                )
        self.store.sync(lsn)
        return status, resp

    def handle_post_advisory_exploited(
        self, advisory_id: str, auth_headers: list[str], idem_headers: list[str], raw_body: bytes
    ) -> tuple[int, dict[str, Any]]:
        path = f"/advisories/{advisory_id}/exploited"
        with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, {"feed"})
            adv = self.advisories.get(advisory_id)
            if adv is None:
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
            elif adv["withdrawn_day"] is not None:
                err = conflict("withdrawn", f"advisory {advisory_id} has been withdrawn")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, path, cbody, err)
            elif adv["exploited_day"] is not None:
                err = conflict("already_exploited", f"advisory {advisory_id} is already flagged exploited")
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, path, cbody, err)
            elif "since" in body and body["since"] < adv["published_day"]:
                err = conflict(
                    "before_publication",
                    f"since {body['since']} is earlier than advisory publication day {adv['published_day']}",
                )
                status, resp, lsn = self._store_refusal_and_enqueue(caller, key, path, cbody, err)
            else:
                since_val = body.get("since")
                resp = self._apply_exploited(advisory_id, body["day"], since_val)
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
                    "exploited",
                    {"advisory_id": advisory_id, "day": body["day"], "since": since_val, "idem": idem},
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

            min_allowed_day = max(self.highest_accepted_day - 14, self.min_scan_day)
            replay = self._check_idempotency(caller, key, path, cbody)
            if replay is not None:
                status, resp = replay
                lsn = self.store.current_lsn
            elif body["day"] < min_allowed_day:
                err = conflict(
                    "stale_time",
                    f"scan day {body['day']} is earlier than minimum allowed scan day {min_allowed_day}",
                )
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
            params = validate_exposures_query(
                query_items, self.min_as_of, self.min_known_day, self.highest_accepted_day
            )
            filter_dep = params["deployment_id"]
            filter_eco = params["ecosystem"]
            limit = params["limit"]
            after = params["after"]
            as_of = params["as_of"]
            known = params["known"]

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
                cur_seq = self.seq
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
                        due = fix_by_day(exp["opened_day"], adv["severity"])
                        acc_until = self._accepted_until(dep_id, aid, cur_day, cur_seq)
                        is_exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= cur_day
                        rows.append({
                            "deployment_id": dep_id,
                            "advisory_id": aid,
                            "ecosystem": exp["ecosystem"],
                            "package": exp["package"],
                            "version": exp["version"],
                            "via": list(via_map.get((exp["ecosystem"], exp["package"]), ())),
                            "opened_day": exp["opened_day"],
                            "fix_by": due,
                            "exploited": is_exploited,
                            "overdue": cur_day > due and acc_until is None,
                            "accepted_until": acc_until,
                        })
                    if has_more:
                        break
            else:
                cutoff_seq = self.seq if known is None else self._cutoff_seq_for_known(known)
                for dep_id in dep_ids:
                    if after is not None and dep_id < after[0]:
                        continue
                    hist = self._deployment_history_at_known(dep_id, as_of, cutoff_seq)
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
                            _, pkgs_at = _scan_at(self.deployments[dep_id]["scans"], as_of, cutoff_seq)
                            via_map = compute_via_map(pkgs_at, self.releases)
                        iv = active_on_dep[aid]
                        adv = self.advisories[aid]
                        ver_at = _version_history_at(iv["version_history"], as_of)
                        sev_at = _advisory_severity_at(adv, as_of, cutoff_seq)
                        due = fix_by_day(iv["opened_day"], sev_at)
                        acc_until = self._accepted_until(dep_id, aid, as_of, cutoff_seq)
                        is_exploited = (
                            adv["exploited_day"] is not None
                            and adv["exploited_day"] <= as_of
                            and adv["exploited_accepted_seq"] <= cutoff_seq
                        )
                        rows.append({
                            "deployment_id": dep_id,
                            "advisory_id": aid,
                            "ecosystem": iv["ecosystem"],
                            "package": iv["package"],
                            "version": ver_at,
                            "via": list(via_map.get((iv["ecosystem"], iv["package"]), ())),
                            "opened_day": iv["opened_day"],
                            "fix_by": due,
                            "exploited": is_exploited,
                            "overdue": as_of > due and acc_until is None,
                            "accepted_until": acc_until,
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
                    acceptances_by_pair=self.acceptances_by_pair,
                    plans=self.plans,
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
            as_of, known = validate_summary_query(
                query_items, self.min_as_of, self.min_known_day, self.highest_accepted_day
            )

            open_count = 0
            overdue_count = 0
            exploited_count = 0
            risk = 0

            if as_of is None:
                cur_day = self.highest_accepted_day
                cur_seq = self.seq
                for dep_id, held in self.exposures_by_dep.items():
                    if not held:
                        continue
                    crit = self.deployments[dep_id]["criticality"]
                    for aid, exp in held.items():
                        adv = self.advisories[aid]
                        open_count += 1
                        due = fix_by_day(exp["opened_day"], adv["severity"])
                        acc_until = self._accepted_until(dep_id, aid, cur_day, cur_seq)
                        is_overdue = cur_day > due and acc_until is None
                        is_exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= cur_day
                        if is_overdue:
                            overdue_count += 1
                        if is_exploited:
                            exploited_count += 1
                        if acc_until is None:
                            risk += exposure_weight(crit, adv["severity"], is_exploited, is_overdue)
                target_day = cur_day
            else:
                target_day = as_of
                cutoff_seq = self.seq if known is None else self._cutoff_seq_for_known(known)
                for dep_id in self.deployments:
                    hist = self._deployment_history_at_known(dep_id, as_of, cutoff_seq)
                    if not hist:
                        continue
                    crit: int | None = None
                    for iv in hist:
                        if iv["opened_day"] <= as_of and (iv["closed_day"] is None or iv["closed_day"] > as_of):
                            if crit is None:
                                crit = _history_value_at(
                                    self.deployments[dep_id]["criticality_history"], as_of, cutoff_seq
                                )
                            aid = iv["advisory_id"]
                            adv = self.advisories[aid]
                            sev_at = _advisory_severity_at(adv, as_of, cutoff_seq)
                            due = fix_by_day(iv["opened_day"], sev_at)
                            acc_until = self._accepted_until(dep_id, aid, as_of, cutoff_seq)
                            open_count += 1
                            is_overdue = as_of > due and acc_until is None
                            is_exploited = (
                                adv["exploited_day"] is not None
                                and adv["exploited_day"] <= as_of
                                and adv["exploited_accepted_seq"] <= cutoff_seq
                            )
                            if is_overdue:
                                overdue_count += 1
                            if is_exploited:
                                exploited_count += 1
                            if acc_until is None:
                                risk += exposure_weight(crit, sev_at, is_exploited, is_overdue)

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
