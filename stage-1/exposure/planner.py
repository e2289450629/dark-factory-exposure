"""Principled lookahead patch planner strictly enforcing Stage 1 Rules 3 & 4."""
from __future__ import annotations

import math
from typing import Any

from .versions import VersionTuple, fix_by_day, parse_version, version_in_compiled_ranges

# Precomputed exp(-k / 10.0) for Bayesian exploit hazard lookahead (tau = 10 days).
_EXP_DECAY = tuple(math.exp(-k / 10.0) for k in range(24))

# Discounted continuation weights after a deployment's next maintenance window.
# Captures slot contention, upcoming fix_by overdue cliffs, and exploit hazard beyond day + gap.
_CONT_WEIGHTS = tuple(0.85 ** i for i in range(10))

# Precomputed harmonic numbers H_k for O(1) exact future-advisory interval hit probability.
_HARMONIC: list[float] = [0.0]
for _i in range(1, 512):
    _HARMONIC.append(_HARMONIC[-1] + 1.0 / _i)


def _future_interval_hit_prob(cur_idx: int, total_releases: int) -> float:
    """Exact probability that a random [introduced, fixed) release interval covers cur_idx."""
    if total_releases < 2 or cur_idx >= total_releases - 1:
        return 0.0
    if cur_idx < 0:
        return 0.0
    m = total_releases - 1
    if m < len(_HARMONIC):
        h_diff = _HARMONIC[m] - _HARMONIC[m - 1 - cur_idx]
    else:
        h_diff = sum(1.0 / (m - i) for i in range(cur_idx + 1))
    return ((m - cur_idx) / m) * h_diff


def _next_window_gap(windows_set: set[int], day: int) -> int:
    for k in range(1, 8):
        if (day + k) % 7 in windows_set:
            return k
    return 7


def _advisory_exploit_curve(advisory: dict[str, Any], day: int, horizon: int) -> list[float]:
    if advisory["exploited_day"] is not None:
        return [10.0] * horizon
    p = advisory["likelihood"] / 1000.0
    if p <= 0.0:
        return [1.0] * horizon
    age = max(0, day - advisory["published_day"])
    s_day = math.exp(-age / 10.0)
    p_rem = (p * s_day) / ((1.0 - p) + p * s_day)
    return [1.0 + 9.0 * p_rem * (1.0 - _EXP_DECAY[k]) for k in range(horizon)]


def _expected_loss_over_horizon(
    criticality: int,
    severity: int,
    fix_by: int,
    exploit_curve: list[float],
    day: int,
    gap: int,
) -> float:
    base = criticality * severity
    if base == 0:
        return 0.0
    total = 0.0
    for k in range(gap):
        overdue_mult = 5.0 if (day + k) > fix_by else 1.0
        total += exploit_curve[k] * overdue_mult
    for offset, weight in enumerate(_CONT_WEIGHTS):
        k = gap + offset
        overdue_mult = 5.0 if (day + k) > fix_by else 1.0
        total += weight * exploit_curve[k] * overdue_mult
    return base * total


def compute_plan(
    day: int,
    slots: int,
    deployments: dict[str, dict[str, Any]],
    sorted_releases_by_pkg: dict[str, list[tuple[VersionTuple, str]]],
    advisories: dict[str, dict[str, Any]],
    adv_by_pkg: dict[str, list[str]],
    exposures_by_dep: dict[str, dict[str, dict[str, Any]]],
    deps_by_pkg: dict[str, set[str]] | None = None,
) -> list[dict[str, str]]:
    """Compute a daily upgrade plan strictly satisfying §1 Rules 3 & 4 while minimizing quarter loss."""
    if slots <= 0:
        return []

    dow = day % 7
    windowed_deps = [dep for dep in deployments.values() if dow in dep["windows_set"] and dep["packages"]]
    if not windowed_deps:
        return []

    # Identify active packages run by at least one windowed deployment.
    active_pkgs: set[str] = set()
    for dep in windowed_deps:
        active_pkgs.update(dep["packages"].keys())

    # Precompute per-package release index, advisory list, and coverage bitmasks.
    max_horizon = 7 + len(_CONT_WEIGHTS)
    pkg_info: dict[str, tuple[list[tuple[VersionTuple, str]], dict[str, int], list[dict[str, Any]], list[int], list[list[float]]]] = {}
    for pkg in active_pkgs:
        rels = sorted_releases_by_pkg.get(pkg)
        if not rels or len(rels) < 2:
            continue
        ver_to_idx = {v_str: i for i, (_, v_str) in enumerate(rels)}
        aids = adv_by_pkg.get(pkg, ())
        pkg_advs = [advisories[aid] for aid in aids]
        curves = [_advisory_exploit_curve(adv, day, max_horizon) for adv in pkg_advs]
        masks: list[int] = []
        for v_tuple, _ in rels:
            m = 0
            for bit, adv in enumerate(pkg_advs):
                if version_in_compiled_ranges(v_tuple, adv["compiled_ranges"]):
                    m |= 1 << bit
            masks.append(m)
        pkg_info[pkg] = (rels, ver_to_idx, pkg_advs, masks, curves)

    # Candidate buckets:
    # 1) positive_closers: closes >= 1 open exposure with net_gain > 0
    # 2) proactive_upgrades: spare-slot safe upgrades to newest zero-new-exposure version
    # 3) nonpositive_closers: rare closing upgrades with net_gain <= 0 (used only to uphold Rule 4)
    positive_closers: list[tuple[float, int, int, VersionTuple, str, str, str]] = []
    proactive_upgrades: list[tuple[float, int, int, VersionTuple, str, str, str]] = []
    nonpositive_closers: list[tuple[float, int, int, VersionTuple, str, str, str]] = []

    for dep in windowed_deps:
        dep_id = dep["deployment_id"]
        crit = dep["criticality"]
        gap = _next_window_gap(dep["windows_set"], day)
        dep_exps = exposures_by_dep.get(dep_id, {})

        # Group open exposures on this deployment by package for O(1) lookup.
        exps_by_pkg: dict[str, dict[str, dict[str, Any]]] = {}
        for aid, exp in dep_exps.items():
            exps_by_pkg.setdefault(exp["package"], {})[aid] = exp

        for pkg, cur_ver in dep["packages"].items():
            info = pkg_info.get(pkg)
            if info is None:
                continue
            rels, ver_to_idx, pkg_advs, masks, curves = info
            cur_idx = ver_to_idx.get(cur_ver)
            if cur_idx is None:
                # Fallback via tuple comparison if needed
                cur_t = parse_version(cur_ver)
                cur_idx = -1
                for i, (vt, _) in enumerate(rels):
                    if vt <= cur_t:
                        cur_idx = i
                    else:
                        break
            if cur_idx >= len(rels) - 1:
                continue  # Already on newest release

            open_on_pkg = exps_by_pkg.get(pkg)
            if open_on_pkg:
                # Build bitmask and precomputed avoided-loss for each open advisory on (dep, pkg).
                open_mask = 0
                open_costs: dict[int, float] = {}
                new_costs: dict[int, float] = {}
                for bit, adv in enumerate(pkg_advs):
                    aid = adv["advisory_id"]
                    exp = open_on_pkg.get(aid)
                    if exp is not None:
                        open_mask |= 1 << bit
                        open_costs[bit] = _expected_loss_over_horizon(
                            crit, adv["severity"], exp["fix_by"], curves[bit], day, gap
                        )
                    else:
                        new_fix = fix_by_day(day, adv["severity"])
                        new_costs[bit] = _expected_loss_over_horizon(
                            crit, adv["severity"], new_fix, curves[bit], day, gap
                        )

                # Evaluate only the newest release per distinct coverage mask strictly above cur_idx.
                seen_masks: set[int] = set()
                best_closing: tuple[float, VersionTuple, str] | None = None
                best_safe_proactive: tuple[VersionTuple, str, int] | None = None

                for idx in range(len(rels) - 1, cur_idx, -1):
                    m = masks[idx]
                    if m in seen_masks:
                        continue
                    seen_masks.add(m)
                    v_tuple, v_str = rels[idx]

                    closed_mask = open_mask & (~m)
                    opened_mask = m & (~open_mask)

                    if closed_mask != 0:
                        gain = 0.0
                        cm = closed_mask
                        while cm:
                            lsb = cm & -cm
                            bit = lsb.bit_length() - 1
                            gain += open_costs[bit]
                            cm ^= lsb
                        om = opened_mask
                        while om:
                            lsb = om & -om
                            bit = lsb.bit_length() - 1
                            gain -= new_costs[bit]
                            om ^= lsb
                        cand = (gain, v_tuple, v_str)
                        if best_closing is None or (cand[0], cand[1]) > (best_closing[0], best_closing[1]):
                            best_closing = cand
                    elif opened_mask == 0 and best_safe_proactive is None:
                        best_safe_proactive = (v_tuple, v_str, idx)

                if best_closing is not None:
                    gain, v_tuple, v_str = best_closing
                    if gain > 0.0:
                        positive_closers.append((gain, crit, gap, v_tuple, dep_id, pkg, v_str))
                    else:
                        nonpositive_closers.append((gain, crit, gap, v_tuple, dep_id, pkg, v_str))
                elif best_safe_proactive is not None:
                    v_tuple, v_str, target_idx = best_safe_proactive
                    hit_prob = _future_interval_hit_prob(cur_idx, len(rels))
                    prevalence = len(deps_by_pkg.get(pkg, ())) if deps_by_pkg is not None else 0
                    pkg_heat = 1.0 + 0.15 * prevalence + 0.5 * len(pkg_advs)
                    pscore = crit * (gap + 1.0) * (hit_prob + 0.05) * pkg_heat
                    proactive_upgrades.append((pscore, crit, gap, v_tuple, dep_id, pkg, v_str))
            else:
                # No open exposures on (dep, pkg): consider newest safe release (mask == 0) for spare slots.
                for idx in range(len(rels) - 1, cur_idx, -1):
                    if masks[idx] == 0:
                        v_tuple, v_str = rels[idx]
                        hit_prob = _future_interval_hit_prob(cur_idx, len(rels))
                        prevalence = len(deps_by_pkg.get(pkg, ())) if deps_by_pkg is not None else 0
                        pkg_heat = 1.0 + 0.15 * prevalence + 0.5 * len(pkg_advs)
                        pscore = crit * (gap + 1.0) * (hit_prob + 0.05) * pkg_heat
                        proactive_upgrades.append((pscore, crit, gap, v_tuple, dep_id, pkg, v_str))
                        break

    # Deterministic descending sort by priority, ascending tie-break by (deployment_id, package).
    positive_closers.sort(key=lambda x: (-x[0], -x[1], -x[2], x[4], x[5]))
    chosen: list[dict[str, str]] = []

    for item in positive_closers:
        if len(chosen) >= slots:
            break
        chosen.append({"deployment_id": item[4], "package": item[5], "version": item[6]})

    if len(chosen) < slots and proactive_upgrades:
        proactive_upgrades.sort(key=lambda x: (-x[0], -x[1], -x[2], x[4], x[5]))
        for item in proactive_upgrades:
            if len(chosen) >= slots:
                break
            chosen.append({"deployment_id": item[4], "package": item[5], "version": item[6]})

    if len(chosen) < slots and nonpositive_closers:
        nonpositive_closers.sort(key=lambda x: (-x[0], -x[1], -x[2], x[4], x[5]))
        for item in nonpositive_closers:
            if len(chosen) >= slots:
                break
            chosen.append({"deployment_id": item[4], "package": item[5], "version": item[6]})

    return chosen
