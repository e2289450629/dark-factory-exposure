"""Stage 2 shared-slot, freeze-aware lookahead patch planner strictly enforcing Rules 3 & 4."""
from __future__ import annotations

import math
from typing import Any

from .versions import VersionOrder, fix_by_day, parse_version_order, version_in_compiled_ranges

# Precomputed exp(-k / 10.0) for Bayesian exploit hazard lookahead (tau = 10 days).
_MAX_GAP = 28
_CONT_WEIGHTS = tuple(0.85 ** i for i in range(10))
_MAX_HORIZON = _MAX_GAP + len(_CONT_WEIGHTS)
_EXP_DECAY = tuple(math.exp(-k / 10.0) for k in range(_MAX_HORIZON + 2))

# Precomputed harmonic numbers H_k for O(1) future-advisory interval hit probability.
_HARMONIC: list[float] = [0.0]
for _i in range(1, 512):
    _HARMONIC.append(_HARMONIC[-1] + 1.0 / _i)


def _future_interval_hit_prob(cur_idx: int, total_releases: int) -> float:
    if total_releases < 2 or cur_idx < 0 or cur_idx >= total_releases - 1:
        return 0.0
    m = total_releases - 1
    if m < len(_HARMONIC):
        h_diff = _HARMONIC[m] - _HARMONIC[m - 1 - cur_idx]
    else:
        h_diff = sum(1.0 / (m - i) for i in range(cur_idx + 1))
    return ((m - cur_idx) / m) * h_diff


def _is_frozen(freezes: list[tuple[int, int]], day: int) -> bool:
    for start, until in freezes:
        if start <= day <= until:
            return True
    return False


def _next_patchable_gap(windows_set: set[int], freezes: list[tuple[int, int]], day: int) -> int:
    for k in range(1, _MAX_GAP + 1):
        t = day + k
        if (t % 7) in windows_set and not _is_frozen(freezes, t):
            return k
    return _MAX_GAP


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
    sorted_releases_by_pkg: dict[tuple[str, str], list[tuple[VersionOrder, str]]],
    releases: dict[tuple[str, str, VersionOrder], dict[str, Any]],
    advisories: dict[str, dict[str, Any]],
    adv_by_pkg: dict[tuple[str, str], list[str]],
    exposures_by_dep: dict[str, dict[str, dict[str, Any]]],
    freezes_by_dep: dict[str, list[tuple[int, int]]],
    deps_by_pkg: dict[tuple[str, str], set[str]] | None = None,
) -> list[dict[str, str]]:
    """Compute a Stage 2 daily upgrade plan maximizing fleet-wide lookahead risk reduction per slot."""
    if slots <= 0:
        return []

    dow = day % 7
    eligible_deps: list[tuple[dict[str, Any], int]] = []
    max_gap_seen = 1
    for dep in deployments.values():
        if not dep["packages"] or dow not in dep["windows_set"]:
            continue
        dep_freezes = freezes_by_dep.get(dep["deployment_id"], ())
        if dep_freezes and _is_frozen(dep_freezes, day):
            continue
        gap = _next_patchable_gap(dep["windows_set"], dep_freezes, day)
        if gap > max_gap_seen:
            max_gap_seen = gap
        eligible_deps.append((dep, gap))

    if not eligible_deps:
        return []

    horizon = max_gap_seen + len(_CONT_WEIGHTS)

    # Identify active (ecosystem, package) pairs run by at least one eligible deployment.
    active_pkgs: set[tuple[str, str]] = set()
    for dep, _ in eligible_deps:
        active_pkgs.update(dep["packages"].keys())

    # Precompute per-package non-yanked releases, distinct-mask dominant targets, and advisory curves.
    # Dominance theorem: among non-yanked releases with the exact same advisory coverage mask `m`,
    # the NEWEST release strictly dominates all older ones across every deployment.
    pkg_info: dict[
        tuple[str, str],
        tuple[
            list[tuple[VersionOrder, str]],  # all sorted releases (for index / hit_prob)
            list[tuple[VersionOrder, str, int, int]],  # dominant non-yanked targets: (vkey, vstr, mask, all_idx)
            list[dict[str, Any]],  # pkg advisories
            list[list[float]],  # exploit curves
        ],
    ] = {}

    for pkg_key in active_pkgs:
        all_rels = sorted_releases_by_pkg.get(pkg_key)
        if not all_rels or len(all_rels) < 2:
            continue
        eco, pkg = pkg_key
        aids = adv_by_pkg.get(pkg_key, ())
        pkg_advs = [advisories[aid] for aid in aids]
        curves = [_advisory_exploit_curve(adv, day, horizon) for adv in pkg_advs]

        # Scan newest-to-oldest to keep only the newest non-yanked release per distinct coverage mask.
        seen_masks: set[int] = set()
        dominant_targets: list[tuple[VersionOrder, str, int, int]] = []
        for idx in range(len(all_rels) - 1, -1, -1):
            vkey, vstr = all_rels[idx]
            rel_rec = releases.get((eco, pkg, vkey))
            if rel_rec is None or rel_rec["yanked_day"] is not None:
                continue
            m = 0
            for bit, adv in enumerate(pkg_advs):
                if version_in_compiled_ranges(vkey, adv["compiled_ranges"]):
                    m |= 1 << bit
            if m not in seen_masks:
                seen_masks.add(m)
                dominant_targets.append((vkey, vstr, m, idx))
        if not dominant_targets:
            continue
        pkg_info[pkg_key] = (all_rels, dominant_targets, pkg_advs, curves)

    if not pkg_info:
        return []

    # Structures for greedy selection:
    # Plain units: each (dep_id, "plain", pkg) costs 1 slot on its own.
    plain_positive: list[tuple[float, int, int, VersionOrder, str, str, str]] = []
    plain_proactive: list[tuple[float, int, int, VersionOrder, str, str, str]] = []

    # Shared non-plain cohorts keyed by (eco, pkg, vkey):
    # maps cohort_key -> {
    #   "vstr": str, "vkey": VersionOrder, "eco": str, "pkg": str,
    #   "closers": list[(dep_id, gain)],       # closes >= 1 open exposure with gain > 0
    #   "piggybacks": list[(dep_id, pscore)],  # opens 0 new exposures (safe zero-slot ride-along)
    # }
    cohorts: dict[tuple[str, str, VersionOrder], dict[str, Any]] = {}

    # Rule 4 fallback pool: every (dep_id, eco, pkg) that has ANY non-yanked closing target
    # (stores best (gain, vkey, vstr) among closing targets).
    fallback_closers: list[tuple[float, str, str, str, VersionOrder, str]] = []

    for dep, gap in eligible_deps:
        dep_id = dep["deployment_id"]
        crit = dep["criticality"]
        dep_exps = exposures_by_dep.get(dep_id, {})

        exps_by_pkg: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
        for aid, exp in dep_exps.items():
            exps_by_pkg.setdefault((exp["ecosystem"], exp["package"]), {})[aid] = exp

        for pkg_key, cur_ver_str in dep["packages"].items():
            info = pkg_info.get(pkg_key)
            if info is None:
                continue
            eco, pkg = pkg_key
            all_rels, dominant_targets, pkg_advs, curves = info
            cur_vkey = parse_version_order(eco, cur_ver_str)

            # Quick check: must be strictly older than at least one dominant target (dominant_targets[0] is newest).
            if not (cur_vkey < dominant_targets[0][0]):
                continue

            # Find cur_idx in all_rels for future-interval hit probability.
            cur_idx = -1
            for i, (vk, _) in enumerate(all_rels):
                if vk <= cur_vkey:
                    cur_idx = i
                else:
                    break
            hit_prob = _future_interval_hit_prob(cur_idx, len(all_rels))
            prevalence = len(deps_by_pkg.get(pkg_key, ())) if deps_by_pkg is not None else 0
            pkg_heat = 1.0 + 0.15 * prevalence + 0.5 * len(pkg_advs)
            proactive_val = crit * (gap + 1.0) * (hit_prob + 0.05) * pkg_heat

            open_on_pkg = exps_by_pkg.get(pkg_key)
            open_mask = 0
            open_costs: dict[int, float] = {}
            new_costs: dict[int, float] = {}
            if open_on_pkg:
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

            best_closing_any: tuple[float, VersionOrder, str] | None = None
            best_safe_proactive: tuple[VersionOrder, str] | None = None
            pending_piggybacks: list[tuple[VersionOrder, str]] = []

            for vkey, vstr, mask, _ in dominant_targets:
                if not (cur_vkey < vkey):
                    continue
                if open_on_pkg:
                    closed_mask = open_mask & (~mask)
                    opened_mask = mask & (~open_mask)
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
                        cand = (gain, vkey, vstr)
                        if best_closing_any is None or (cand[0], cand[1]) > (best_closing_any[0], best_closing_any[1]):
                            best_closing_any = cand
                        if eco != "plain" and gain > 0.0:
                            ckey = (eco, pkg, vkey)
                            coh = cohorts.get(ckey)
                            if coh is None:
                                coh = {"eco": eco, "pkg": pkg, "vkey": vkey, "vstr": vstr, "closers": [], "piggybacks": []}
                                cohorts[ckey] = coh
                            coh["closers"].append((dep_id, gain))
                    elif opened_mask == 0:
                        if best_safe_proactive is None:
                            best_safe_proactive = (vkey, vstr)
                        if eco != "plain":
                            pending_piggybacks.append((vkey, vstr))
                else:
                    # No open exposures on (dep, eco, pkg): only safe targets (mask == 0) considered.
                    if mask == 0:
                        if best_safe_proactive is None:
                            best_safe_proactive = (vkey, vstr)
                        if eco != "plain":
                            pending_piggybacks.append((vkey, vstr))

            if best_closing_any is not None:
                gain, vkey, vstr = best_closing_any
                fallback_closers.append((gain, dep_id, eco, pkg, vkey, vstr))
                if eco == "plain" and gain > 0.0:
                    plain_positive.append((gain, crit, gap, vkey, dep_id, pkg, vstr))
            else:
                # Only allow proactive piggybacking when this (dep, eco, pkg) has no closable exposure.
                if eco == "plain":
                    if best_safe_proactive is not None:
                        vkey, vstr = best_safe_proactive
                        plain_proactive.append((proactive_val, crit, gap, vkey, dep_id, pkg, vstr))
                else:
                    for vkey, vstr in pending_piggybacks:
                        ckey = (eco, pkg, vkey)
                        coh = cohorts.get(ckey)
                        if coh is None:
                            coh = {"eco": eco, "pkg": pkg, "vkey": vkey, "vstr": vstr, "closers": [], "piggybacks": []}
                            cohorts[ckey] = coh
                        coh["piggybacks"].append((dep_id, proactive_val))

    # Sort plain queues descending once.
    plain_positive.sort(key=lambda x: (-x[0], -x[1], -x[2], x[4], x[5]))
    plain_proactive.sort(key=lambda x: (-x[0], -x[1], -x[2], x[4], x[5]))

    chosen: list[dict[str, str]] = []
    assigned: set[tuple[str, str, str]] = set()  # (dep_id, eco, pkg)
    chosen_cohorts: set[tuple[str, str, VersionOrder]] = set()
    used_slots = 0

    plain_pos_idx = 0
    active_cohorts = list(cohorts.values())

    # Phase 1: Greedy marginal-gain selection over positive exposure-closing 1-slot units.
    while used_slots < slots:
        # Advance plain_pos_idx past already-assigned entries (none should be, but safe).
        while plain_pos_idx < len(plain_positive):
            pitem = plain_positive[plain_pos_idx]
            if (pitem[4], "plain", pitem[5]) not in assigned:
                break
            plain_pos_idx += 1

        best_kind: str | None = None
        best_score = 0.0
        best_tie: tuple = ()
        best_cohort: dict[str, Any] | None = None

        if plain_pos_idx < len(plain_positive):
            pitem = plain_positive[plain_pos_idx]
            best_kind = "plain"
            best_score = pitem[0]
            best_tie = (pitem[4], "plain", pitem[5])

        for coh in active_cohorts:
            ckey = (coh["eco"], coh["pkg"], coh["vkey"])
            if ckey in chosen_cohorts:
                continue
            eco = coh["eco"]
            pkg = coh["pkg"]
            total_gain = 0.0
            closer_count = 0
            for dep_id, gain in coh["closers"]:
                if (dep_id, eco, pkg) not in assigned:
                    total_gain += gain
                    closer_count += 1
            if closer_count == 0 or total_gain <= 0.0:
                continue
            # Small tie-break bonus from free piggybacks without distorting real exposure gains.
            piggy_bonus = 0.0
            for dep_id, pval in coh["piggybacks"]:
                if (dep_id, eco, pkg) not in assigned:
                    piggy_bonus += pval
            eff_score = total_gain + 0.05 * piggy_bonus
            tie = (eco, pkg)
            if best_kind is None or eff_score > best_score or (eff_score == best_score and tie < best_tie):
                best_kind = "cohort"
                best_score = eff_score
                best_tie = tie
                best_cohort = coh

        if best_kind is None:
            break

        if best_kind == "plain":
            pitem = plain_positive[plain_pos_idx]
            plain_pos_idx += 1
            dep_id, pkg, vstr = pitem[4], pitem[5], pitem[6]
            assigned.add((dep_id, "plain", pkg))
            chosen.append({"deployment_id": dep_id, "ecosystem": "plain", "package": pkg, "version": vstr})
            used_slots += 1
        else:
            assert best_cohort is not None
            eco = best_cohort["eco"]
            pkg = best_cohort["pkg"]
            vkey = best_cohort["vkey"]
            vstr = best_cohort["vstr"]
            chosen_cohorts.add((eco, pkg, vkey))
            added_any = False
            for dep_id, _ in best_cohort["closers"]:
                if (dep_id, eco, pkg) not in assigned:
                    assigned.add((dep_id, eco, pkg))
                    chosen.append({"deployment_id": dep_id, "ecosystem": eco, "package": pkg, "version": vstr})
                    added_any = True
            # Zero-slot safe proactive piggybacking on the same (eco, pkg, vstr) cohort!
            for dep_id, _ in best_cohort["piggybacks"]:
                if (dep_id, eco, pkg) not in assigned:
                    assigned.add((dep_id, eco, pkg))
                    chosen.append({"deployment_id": dep_id, "ecosystem": eco, "package": pkg, "version": vstr})
                    added_any = True
            if added_any:
                used_slots += 1

    # Phase 2: Spare slots -> safe proactive upgrades (aggregated cohorts for non-plain, single for plain).
    plain_pro_idx = 0
    while used_slots < slots:
        while plain_pro_idx < len(plain_proactive):
            pitem = plain_proactive[plain_pro_idx]
            if (pitem[4], "plain", pitem[5]) not in assigned:
                break
            plain_pro_idx += 1

        best_kind = None
        best_score = 0.0
        best_tie = ()
        best_cohort = None

        if plain_pro_idx < len(plain_proactive):
            pitem = plain_proactive[plain_pro_idx]
            best_kind = "plain"
            best_score = pitem[0]
            best_tie = (pitem[4], "plain", pitem[5])

        for coh in active_cohorts:
            ckey = (coh["eco"], coh["pkg"], coh["vkey"])
            if ckey in chosen_cohorts:
                continue
            eco = coh["eco"]
            pkg = coh["pkg"]
            total_pro = 0.0
            for dep_id, pval in coh["piggybacks"]:
                if (dep_id, eco, pkg) not in assigned:
                    total_pro += pval
            if total_pro <= 0.0:
                continue
            tie = (eco, pkg)
            if best_kind is None or total_pro > best_score or (total_pro == best_score and tie < best_tie):
                best_kind = "cohort"
                best_score = total_pro
                best_tie = tie
                best_cohort = coh

        if best_kind is None:
            break

        if best_kind == "plain":
            pitem = plain_proactive[plain_pro_idx]
            plain_pro_idx += 1
            dep_id, pkg, vstr = pitem[4], pitem[5], pitem[6]
            assigned.add((dep_id, "plain", pkg))
            chosen.append({"deployment_id": dep_id, "ecosystem": "plain", "package": pkg, "version": vstr})
            used_slots += 1
        else:
            assert best_cohort is not None
            eco = best_cohort["eco"]
            pkg = best_cohort["pkg"]
            vkey = best_cohort["vkey"]
            vstr = best_cohort["vstr"]
            chosen_cohorts.add((eco, pkg, vkey))
            added_any = False
            for dep_id, _ in best_cohort["piggybacks"]:
                if (dep_id, eco, pkg) not in assigned:
                    assigned.add((dep_id, eco, pkg))
                    chosen.append({"deployment_id": dep_id, "ecosystem": eco, "package": pkg, "version": vstr})
                    added_any = True
            if added_any:
                used_slots += 1

    # Phase 3: Rule 4 absolute safety guarantee — if slots remain, exhaust any remaining closing upgrades.
    if used_slots < slots and fallback_closers:
        fallback_closers.sort(key=lambda x: (-x[0], x[1], x[2], x[3]))
        for _, dep_id, eco, pkg, vkey, vstr in fallback_closers:
            if (dep_id, eco, pkg) in assigned:
                continue
            if eco != "plain":
                ckey = (eco, pkg, vkey)
                if ckey in chosen_cohorts:
                    assigned.add((dep_id, eco, pkg))
                    chosen.append({"deployment_id": dep_id, "ecosystem": eco, "package": pkg, "version": vstr})
                    continue
                if used_slots >= slots:
                    continue
                chosen_cohorts.add(ckey)
                assigned.add((dep_id, eco, pkg))
                chosen.append({"deployment_id": dep_id, "ecosystem": eco, "package": pkg, "version": vstr})
                used_slots += 1
            else:
                if used_slots >= slots:
                    continue
                assigned.add((dep_id, "plain", pkg))
                chosen.append({"deployment_id": dep_id, "ecosystem": "plain", "package": pkg, "version": vstr})
                used_slots += 1

    return chosen
