"""Stage 4 coupled-requirement, shared-bundle, freeze/acceptance/reliability-aware lookahead planner (Rules 3 & 4)."""
from __future__ import annotations

import math
from typing import Any

from .versions import VersionOrder, fix_by_day, parse_version_order, version_in_compiled_ranges

_MAX_GAP = 28
_CONT_WEIGHTS = tuple(0.85 ** i for i in range(10))
_MAX_HORIZON = _MAX_GAP + len(_CONT_WEIGHTS)
_EXP_DECAY = tuple(math.exp(-k / 10.0) for k in range(_MAX_HORIZON + 2))

_HARMONIC: list[float] = [0.0]
for _i in range(1, 512):
    _HARMONIC.append(_HARMONIC[-1] + 1.0 / _i)

PkgKey = tuple[str, str]
CohortKey = tuple[str, str, VersionOrder]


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


def _accepted_until_on(
    acceptances_by_pair: dict[tuple[str, str], list[tuple[int, int, int]]] | None,
    deployment_id: str,
    advisory_id: str,
    day: int,
) -> int | None:
    if not acceptances_by_pair:
        return None
    accs = acceptances_by_pair.get((deployment_id, advisory_id))
    if not accs:
        return None
    best: int | None = None
    for afrom, auntil, _ in accs:
        if afrom <= day <= auntil:
            if best is None or auntil > best:
                best = auntil
    return best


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
    accepted_until: int | None = None,
) -> float:
    base = criticality * severity
    if base == 0:
        return 0.0
    total = 0.0
    for k in range(gap):
        t = day + k
        if accepted_until is not None and t <= accepted_until:
            continue
        overdue_mult = 5.0 if t > fix_by else 1.0
        total += exploit_curve[k] * overdue_mult
    for offset, weight in enumerate(_CONT_WEIGHTS):
        k = gap + offset
        t = day + k
        if accepted_until is not None and t <= accepted_until:
            continue
        overdue_mult = 5.0 if t > fix_by else 1.0
        total += weight * exploit_curve[k] * overdue_mult
    return base * total


def _in_range(vkey: VersionOrder, intro: VersionOrder | None, fixed: VersionOrder | None) -> bool:
    return (intro is None or vkey >= intro) and (fixed is None or vkey < fixed)


def _find_broken(
    running_vkeys: dict[PkgKey, VersionOrder],
    plan_vkeys: dict[PkgKey, VersionOrder],
    extra_vkeys: dict[PkgKey, VersionOrder],
    releases: dict[tuple[str, str, VersionOrder], dict[str, Any]],
) -> tuple[PkgKey, PkgKey, VersionOrder | None, VersionOrder | None] | None:
    """Return first broken (holder, dep, intro, fixed) on or of a moved package, or None."""
    if not plan_vkeys and not extra_vkeys:
        return None
    moved = set(plan_vkeys.keys()) | set(extra_vkeys.keys())
    moved_ecos = {pk[0] for pk in moved}
    after = dict(running_vkeys)
    after.update(plan_vkeys)
    after.update(extra_vkeys)

    for holder, h_vkey in after.items():
        if holder[0] not in moved_ecos:
            continue
        rel = releases.get((holder[0], holder[1], h_vkey))
        if rel is None:
            continue
        reqs = rel["compiled_requires"]
        if not reqs:
            continue
        holder_moved = holder in moved
        for dep_key, (intro, fixed) in reqs:
            if holder_moved or dep_key in moved:
                dv = after.get(dep_key)
                if dv is None or not _in_range(dv, intro, fixed):
                    return (holder, dep_key, intro, fixed)
    return None


def _marginal_slot_cost(
    extra: dict[PkgKey, tuple[VersionOrder, str]],
    chosen_cohorts: set[CohortKey],
) -> int:
    cost = 0
    seen_new: set[CohortKey] = set()
    for (eco, pkg), (vk, _) in extra.items():
        if eco == "plain":
            cost += 1
        else:
            ck = (eco, pkg, vk)
            if ck not in chosen_cohorts and ck not in seen_new:
                seen_new.add(ck)
                cost += 1
    return cost


def _estimate_execution_multipliers(
    day: int,
    deployments: dict[str, dict[str, Any]],
    plans: dict[int, dict[str, Any]] | None,
) -> tuple[dict[str, float], dict[tuple[str, PkgKey], float]]:
    """Online empirical estimator of team availability (for outages) and pending-late-scan damping."""
    if not plans or day <= 0:
        return {}, {}

    # 1. Track per-team daily confirmed vs unconfirmed distinct deployments over recent 4 days,
    #    and per-(dep, pkg) unconfirmed plan counts since dep's last scan over recent 14 days.
    team_day_confirmed: dict[str, dict[int, int]] = {}
    team_day_unconfirmed: dict[str, dict[int, int]] = {}
    pair_unconfirmed_since_scan: dict[tuple[str, PkgKey], int] = {}

    min_team_day = max(0, day - 4)
    min_late_day = max(0, day - 14)

    for p_day in range(min_late_day, day):
        plan = plans.get(p_day)
        if not plan or not plan["upgrades"]:
            continue
        dep_status_this_day: dict[str, bool] = {}  # did -> True if any planned upgrade confirmed
        for u in plan["upgrades"]:
            did = u["deployment_id"]
            dep = deployments.get(did)
            if dep is None:
                continue
            pkey = (u["ecosystem"], u["package"])
            last_scan = dep["last_scan_day"]
            if last_scan is not None and last_scan > p_day:
                cur_ver = dep["packages"].get(pkey)
                if cur_ver is None:
                    confirmed = True
                else:
                    confirmed = parse_version_order(u["ecosystem"], cur_ver) >= parse_version_order(
                        u["ecosystem"], u["version"]
                    )
                if confirmed:
                    dep_status_this_day[did] = True
                elif did not in dep_status_this_day:
                    dep_status_this_day[did] = False
            else:
                # No scan at all since p_day: could be failed upgrade OR pending late scan.
                if did not in dep_status_this_day:
                    dep_status_this_day[did] = False
                pair_unconfirmed_since_scan[(did, pkey)] = pair_unconfirmed_since_scan.get((did, pkey), 0) + 1

        if p_day >= min_team_day:
            for did, ok in dep_status_this_day.items():
                tid = deployments[did]["team_id"]
                if ok:
                    dmap = team_day_confirmed.setdefault(tid, {})
                    dmap[p_day] = dmap.get(p_day, 0) + 1
                else:
                    dmap = team_day_unconfirmed.setdefault(tid, {})
                    dmap[p_day] = dmap.get(p_day, 0) + 1

    # 2. Compute team reliability multiplier from recent streak of unconfirmed deployments.
    team_mult: dict[str, float] = {}
    all_tids = set(team_day_confirmed.keys()) | set(team_day_unconfirmed.keys())
    for tid in all_tids:
        conf_days = team_day_confirmed.get(tid, {})
        unconf_days = team_day_unconfirmed.get(tid, {})
        if conf_days.get(day - 1, 0) > 0:
            team_mult[tid] = 1.0
            continue

        # Walk backward from day - 1 until hitting a confirmed day or 4 days back.
        streak_unconf_deps = 0
        streak_days = 0
        newest_unconf_age: int | None = None
        for age in range(1, 5):
            pd = day - age
            if pd < 0:
                break
            if conf_days.get(pd, 0) > 0:
                break
            uc = unconf_days.get(pd, 0)
            if uc > 0:
                streak_unconf_deps += uc
                streak_days += 1
                if newest_unconf_age is None:
                    newest_unconf_age = age

        if streak_unconf_deps == 0 or newest_unconf_age is None:
            team_mult[tid] = 1.0
        elif newest_unconf_age >= 3:
            # Outage likely ending (4-day window); recover smoothly.
            team_mult[tid] = 0.70 if newest_unconf_age == 3 else 1.0
        elif streak_days >= 4:
            # 4 consecutive days of outage already elapsed -> high chance team is back today!
            team_mult[tid] = 0.75
        elif streak_unconf_deps >= 3:
            team_mult[tid] = 0.08
        elif streak_unconf_deps == 2:
            team_mult[tid] = 0.16
        else:
            # Single unconfirmed deployment yesterday: mild discount.
            team_mult[tid] = 0.65

    # 3. Compute per-(dep, pkg) pending-late-scan multiplier for healthy teams.
    pair_mult: dict[tuple[str, PkgKey], float] = {}
    for (did, pkey), cnt in pair_unconfirmed_since_scan.items():
        dep = deployments.get(did)
        if dep is None:
            continue
        if team_mult.get(dep["team_id"], 1.0) < 0.5:
            # Already discounted heavily by team outage; don't double-penalize.
            continue
        if cnt == 1:
            pair_mult[(did, pkey)] = 0.58
        elif cnt >= 2:
            pair_mult[(did, pkey)] = 0.15

    return team_mult, pair_mult


def compute_plan(
    day: int,
    slots: int,
    deployments: dict[str, dict[str, Any]],
    sorted_releases_by_pkg: dict[PkgKey, list[tuple[VersionOrder, str]]],
    releases: dict[tuple[str, str, VersionOrder], dict[str, Any]],
    advisories: dict[str, dict[str, Any]],
    adv_by_pkg: dict[PkgKey, list[str]],
    exposures_by_dep: dict[str, dict[str, dict[str, Any]]],
    freezes_by_dep: dict[str, list[tuple[int, int]]],
    deps_by_pkg: dict[PkgKey, set[str]] | None = None,
    acceptances_by_pair: dict[tuple[str, str], list[tuple[int, int, int]]] | None = None,
    plans: dict[int, dict[str, Any]] | None = None,
) -> list[dict[str, str]]:
    """Compute a Stage 4 daily upgrade plan obeying coupled Rule 3 & Rule 4 while minimizing quarter loss."""
    if slots <= 0:
        return []

    dow = day % 7
    eligible_deps: list[tuple[dict[str, Any], int, dict[PkgKey, VersionOrder]]] = []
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
        running_vkeys = {
            pkey: parse_version_order(pkey[0], ver_str)
            for pkey, ver_str in dep["packages"].items()
        }
        eligible_deps.append((dep, gap, running_vkeys))

    if not eligible_deps:
        return []

    team_mult, pair_mult = _estimate_execution_multipliers(day, deployments, plans)
    horizon = max_gap_seen + len(_CONT_WEIGHTS)

    active_pkgs: set[PkgKey] = set()
    for dep, _, _ in eligible_deps:
        active_pkgs.update(dep["packages"].keys())

    # Precompute per-package non-yanked releases, active (non-withdrawn) advisory lists, curves, and coverage masks.
    ny_releases: dict[PkgKey, list[tuple[VersionOrder, str]]] = {}
    pkg_adv_info: dict[PkgKey, tuple[list[dict[str, Any]], list[list[float]], dict[VersionOrder, int]]] = {}
    for pkey in active_pkgs:
        all_rels = sorted_releases_by_pkg.get(pkey, ())
        eco, pkg = pkey
        ny = [
            (vk, vs)
            for vk, vs in all_rels
            if (rel := releases.get((eco, pkg, vk))) is not None and rel["yanked_day"] is None
        ]
        ny_releases[pkey] = ny

        aids = adv_by_pkg.get(pkey, ())
        pkg_advs = [advisories[aid] for aid in aids if advisories[aid]["withdrawn_day"] is None]
        curves = [_advisory_exploit_curve(adv, day, horizon) for adv in pkg_advs]
        mask_map: dict[VersionOrder, int] = {}
        for vk, _ in ny:
            m = 0
            for bit, adv in enumerate(pkg_advs):
                if version_in_compiled_ranges(vk, adv["compiled_ranges"]):
                    m |= 1 << bit
            mask_map[vk] = m
        pkg_adv_info[pkey] = (pkg_advs, curves, mask_map)

    # Precompute per-deployment exposure maps & open/unaccepted loss tables.
    # dep_pkg_loss_ctx[(did, pkey)] = (open_mask, unaccepted_mask, open_costs)
    dep_by_id: dict[str, tuple[dict[str, Any], int, dict[PkgKey, VersionOrder]]] = {}
    dep_exps_by_pkg: dict[str, dict[PkgKey, dict[str, dict[str, Any]]]] = {}
    dep_pkg_loss_ctx: dict[tuple[str, PkgKey], tuple[int, int, dict[int, float]]] = {}

    for dep, gap, running_vkeys in eligible_deps:
        did = dep["deployment_id"]
        crit = dep["criticality"]
        dep_by_id[did] = (dep, gap, running_vkeys)
        exps_map: dict[PkgKey, dict[str, dict[str, Any]]] = {}
        for aid, exp in exposures_by_dep.get(did, {}).items():
            exps_map.setdefault((exp["ecosystem"], exp["package"]), {})[aid] = exp
        dep_exps_by_pkg[did] = exps_map

        for pkey, open_on_pkg in exps_map.items():
            if not open_on_pkg or pkey not in running_vkeys:
                continue
            pkg_advs, curves, _ = pkg_adv_info[pkey]
            open_mask = 0
            unaccepted_mask = 0
            open_costs: dict[int, float] = {}
            for bit, adv in enumerate(pkg_advs):
                aid = adv["advisory_id"]
                exp = open_on_pkg.get(aid)
                if exp is not None:
                    open_mask |= 1 << bit
                    acc_until = _accepted_until_on(acceptances_by_pair, did, aid, day)
                    if acc_until is None:
                        unaccepted_mask |= 1 << bit
                    due = fix_by_day(exp["opened_day"], adv["severity"])
                    open_costs[bit] = _expected_loss_over_horizon(
                        crit, adv["severity"], due, curves[bit], day, gap, accepted_until=acc_until
                    )
            dep_pkg_loss_ctx[(did, pkey)] = (open_mask, unaccepted_mask, open_costs)

    def bundle_net_gain(did: str, bundle: dict[PkgKey, tuple[VersionOrder, str]]) -> float:
        dep, gap, _ = dep_by_id[did]
        crit = dep["criticality"]
        t_mult = team_mult.get(dep["team_id"], 1.0)
        total = 0.0
        for pkey, (vk, _) in bundle.items():
            ctx = dep_pkg_loss_ctx.get((did, pkey))
            if ctx is not None:
                open_mask, _, open_costs = ctx
            else:
                open_mask, open_costs = 0, {}
            pkg_advs, curves, mask_map = pkg_adv_info[pkey]
            mask = mask_map.get(vk, 0)
            pkg_total = 0.0
            cm = open_mask & (~mask)
            while cm:
                lsb = cm & -cm
                bit = lsb.bit_length() - 1
                pkg_total += open_costs[bit]
                cm ^= lsb
            om = mask & (~open_mask)
            while om:
                lsb = om & -om
                bit = lsb.bit_length() - 1
                adv = pkg_advs[bit]
                acc_until = _accepted_until_on(acceptances_by_pair, did, adv["advisory_id"], day)
                new_fix = fix_by_day(day, adv["severity"])
                pkg_total -= _expected_loss_over_horizon(
                    crit, adv["severity"], new_fix, curves[bit], day, gap, accepted_until=acc_until
                )
                om ^= lsb
            p_mult = pair_mult.get((did, pkey), 1.0)
            total += pkg_total * t_mult * p_mult
        return total

    def solve_bundle_for_target(
        running_vkeys: dict[PkgKey, VersionOrder],
        plan_vkeys: dict[PkgKey, VersionOrder],
        target_pkey: PkgKey,
        target_vk: VersionOrder,
        target_vs: str,
        max_slots: int,
        chosen_cohorts: set[CohortKey],
        node_budget: int | None,
    ) -> dict[PkgKey, tuple[VersionOrder, str]] | None:
        """Exact Rule-3 repair DFS starting from {target_pkey: target_vk}, returning valid bundle or None."""
        seen: set[frozenset[tuple[PkgKey, VersionOrder]]] = set()
        nodes = 0

        def dfs(
            chosen: dict[PkgKey, tuple[VersionOrder, str]],
            chosen_vkeys: dict[PkgKey, VersionOrder],
        ) -> dict[PkgKey, tuple[VersionOrder, str]] | None:
            nonlocal nodes
            state_key = frozenset(chosen_vkeys.items())
            if state_key in seen:
                return None
            seen.add(state_key)
            if node_budget is not None:
                nodes += 1
                if nodes > node_budget:
                    return None
            if _marginal_slot_cost(chosen, chosen_cohorts) > max_slots:
                return None

            prob = _find_broken(running_vkeys, plan_vkeys, chosen_vkeys, releases)
            if prob is None:
                return chosen

            holder, dep_key, intro, fixed = prob
            options: list[tuple[PkgKey, VersionOrder, str]] = []

            # Option A: move required package `dep_key` into the required range.
            if dep_key in running_vkeys and dep_key not in chosen and dep_key not in plan_vkeys:
                cur_dv = running_vkeys[dep_key]
                dep_ny = ny_releases.get(dep_key, ())
                for dv, dvs in reversed(dep_ny):
                    if dv > cur_dv and _in_range(dv, intro, fixed):
                        options.append((dep_key, dv, dvs))

            # Option B: move requiring package `holder` to a newer release.
            dep_fixed = (dep_key not in running_vkeys) or (dep_key in chosen) or (dep_key in plan_vkeys)
            if holder not in chosen and holder not in plan_vkeys:
                cur_hv = running_vkeys[holder]
                dep_after = chosen_vkeys.get(dep_key, plan_vkeys.get(dep_key, running_vkeys.get(dep_key)))
                holder_ny = ny_releases.get(holder, ())
                preferred: list[tuple[PkgKey, VersionOrder, str]] = []
                secondary: list[tuple[PkgKey, VersionOrder, str]] = []
                for hv, hvs in reversed(holder_ny):
                    if hv <= cur_hv:
                        break
                    hrel = releases.get((holder[0], holder[1], hv))
                    dep_ok = True
                    if hrel is not None:
                        for req_dep, (r_intro, r_fixed) in hrel["compiled_requires"]:
                            if req_dep == dep_key:
                                dep_ok = dep_after is not None and _in_range(dep_after, r_intro, r_fixed)
                                break
                    if dep_ok:
                        preferred.append((holder, hv, hvs))
                    elif not dep_fixed:
                        secondary.append((holder, hv, hvs))
                options.extend(preferred)
                if not dep_fixed:
                    options.extend(secondary)

            for pkey, vk, vs in options:
                nxt = dict(chosen)
                nxt[pkey] = (vk, vs)
                nxt_vk = dict(chosen_vkeys)
                nxt_vk[pkey] = vk
                res = dfs(nxt, nxt_vk)
                if res is not None:
                    return res
            return None

        return dfs({target_pkey: (target_vk, target_vs)}, {target_pkey: target_vk})

    # ------------------------------------------------------------------
    # Step 1: Discover candidate closing bundles across eligible deployments (unaccepted exposures only).
    # ------------------------------------------------------------------
    sig_bundles: dict[frozenset[CohortKey], list[tuple[str, dict[PkgKey, tuple[VersionOrder, str]], float]]] = {}
    plain_bundles: list[tuple[str, dict[PkgKey, tuple[VersionOrder, str]], float, int]] = []
    closable_pairs: set[tuple[str, PkgKey]] = set()
    empty_cohorts: set[CohortKey] = set()
    empty_plan: dict[PkgKey, VersionOrder] = {}

    for dep, gap, running_vkeys in eligible_deps:
        did = dep["deployment_id"]
        exps_map = dep_exps_by_pkg[did]
        for pkey, open_on_pkg in exps_map.items():
            if not open_on_pkg:
                continue
            _, unaccepted_mask, _ = dep_pkg_loss_ctx[(did, pkey)]
            if unaccepted_mask == 0:
                continue
            cur_vk = running_vkeys[pkey]
            mask_map = pkg_adv_info[pkey][2]
            ny = ny_releases.get(pkey, ())
            closing_targets = [
                (vk, vs)
                for vk, vs in reversed(ny)
                if vk > cur_vk and (unaccepted_mask & (~mask_map.get(vk, 0))) != 0
            ]
            if not closing_targets:
                continue

            found_sigs_on_dep: set[frozenset[tuple[PkgKey, VersionOrder]]] = set()
            seen_target_masks_ok: set[int] = set()

            for vk, vs in closing_targets:
                m = mask_map.get(vk, 0)
                if m in seen_target_masks_ok:
                    continue
                bundle = solve_bundle_for_target(
                    running_vkeys,
                    empty_plan,
                    pkey,
                    vk,
                    vs,
                    slots,
                    empty_cohorts,
                    node_budget=120,
                )
                if bundle is None:
                    continue
                closable_pairs.add((did, pkey))
                if len(bundle) == 1:
                    seen_target_masks_ok.add(m)
                b_key = frozenset((p, v[0]) for p, v in bundle.items())
                if b_key in found_sigs_on_dep:
                    continue
                found_sigs_on_dep.add(b_key)

                gain = bundle_net_gain(did, bundle)
                if gain <= 0.0:
                    continue

                if pkey[0] == "plain":
                    plain_bundles.append((did, bundle, gain, len(bundle)))
                else:
                    sig = frozenset((p[0], p[1], v[0]) for p, v in bundle.items())
                    sig_bundles.setdefault(sig, []).append((did, bundle, gain))

    # ------------------------------------------------------------------
    # Step 2: Phase 1 Greedy Value-Density Selection (with small-rem knapsack check).
    # ------------------------------------------------------------------
    chosen_upgrades: list[dict[str, str]] = []
    plan_vkeys_by_dep: dict[str, dict[PkgKey, VersionOrder]] = {did: {} for did in dep_by_id}
    chosen_cohorts: set[CohortKey] = set()
    chosen_cohort_spellings: dict[CohortKey, str] = {}
    used_slots = 0

    all_sigs = list(sig_bundles.keys())

    while used_slots < slots:
        rem = slots - used_slots

        best_zero: tuple[float, tuple, str, Any] | None = None
        best_pos: tuple[float, float, int, tuple, str, Any] | None = None
        top_1slot_gains: list[float] = []
        best_multislot: tuple[float, int, tuple, str, Any] | None = None

        for idx, (did, bundle, gain, cost) in enumerate(plain_bundles):
            if cost > rem:
                continue
            pv = plan_vkeys_by_dep[did]
            if any(pk in pv for pk in bundle):
                continue
            if pv:
                extra_vk = {pk: v[0] for pk, v in bundle.items()}
                if _find_broken(dep_by_id[did][2], pv, extra_vk, releases) is not None:
                    continue
            density = gain / cost
            tie = (0, did, idx)
            cand = (density, gain, cost, tie, "plain", (did, bundle))
            if best_pos is None or (cand[0], cand[1]) > (best_pos[0], best_pos[1]):
                best_pos = cand
            if cost == 1:
                top_1slot_gains.append(gain)
            elif best_multislot is None or gain > best_multislot[0]:
                best_multislot = (gain, cost, tie, "plain", (did, bundle))

        for sig in all_sigs:
            mc = 0
            for ck in sig:
                if ck not in chosen_cohorts:
                    mc += 1
            if mc > rem:
                continue
            eligible_items: list[tuple[str, dict[PkgKey, tuple[VersionOrder, str]], float]] = []
            total_gain = 0.0
            seen_deps_in_sig: set[str] = set()
            for did, bundle, gain in sig_bundles[sig]:
                if did in seen_deps_in_sig:
                    continue
                pv = plan_vkeys_by_dep[did]
                if any(pk in pv for pk in bundle):
                    continue
                if pv:
                    extra_vk = {pk: v[0] for pk, v in bundle.items()}
                    if _find_broken(dep_by_id[did][2], pv, extra_vk, releases) is not None:
                        continue
                seen_deps_in_sig.add(did)
                eligible_items.append((did, bundle, gain))
                total_gain += gain
            if not eligible_items or total_gain <= 0.0:
                continue

            tie = (1, len(sig), sorted((ck[0], ck[1]) for ck in sig))
            if mc == 0:
                if best_zero is None or (total_gain, tie) > (best_zero[0], best_zero[1]):
                    best_zero = (total_gain, tie, "sig", (sig, eligible_items))
            else:
                density = total_gain / mc
                cand = (density, total_gain, mc, tie, "sig", (sig, eligible_items))
                if best_pos is None or (cand[0], cand[1]) > (best_pos[0], best_pos[1]):
                    best_pos = cand
                if mc == 1:
                    top_1slot_gains.append(total_gain)
                elif best_multislot is None or total_gain > best_multislot[0]:
                    best_multislot = (total_gain, mc, tie, "sig", (sig, eligible_items))

        pick_kind: str | None = None
        pick_payload: Any = None
        if best_zero is not None:
            pick_kind, pick_payload = best_zero[2], best_zero[3]
        elif best_pos is not None:
            if rem <= 6 and best_multislot is not None and best_pos[2] == 1:
                top_1slot_gains.sort(reverse=True)
                sum_top_1 = sum(top_1slot_gains[:rem])
                if best_multislot[0] > sum_top_1:
                    pick_kind, pick_payload = best_multislot[3], best_multislot[4]
                else:
                    pick_kind, pick_payload = best_pos[4], best_pos[5]
            else:
                pick_kind, pick_payload = best_pos[4], best_pos[5]
        else:
            break

        if pick_kind == "plain":
            did, bundle = pick_payload
            pv = plan_vkeys_by_dep[did]
            for pk, (vk, vs) in bundle.items():
                pv[pk] = vk
                chosen_upgrades.append({
                    "deployment_id": did,
                    "ecosystem": pk[0],
                    "package": pk[1],
                    "version": vs,
                })
            used_slots += len(bundle)
        else:
            sig, eligible_items = pick_payload
            added_cohorts = 0
            for did, bundle, _ in eligible_items:
                pv = plan_vkeys_by_dep[did]
                if any(pk in pv for pk in bundle):
                    continue
                if pv:
                    extra_vk = {pk: v[0] for pk, v in bundle.items()}
                    if _find_broken(dep_by_id[did][2], pv, extra_vk, releases) is not None:
                        continue
                for pk, (vk, vs) in bundle.items():
                    pv[pk] = vk
                    ck = (pk[0], pk[1], vk)
                    if ck not in chosen_cohorts:
                        chosen_cohorts.add(ck)
                        chosen_cohort_spellings[ck] = vs
                        added_cohorts += 1
                    chosen_upgrades.append({
                        "deployment_id": did,
                        "ecosystem": pk[0],
                        "package": pk[1],
                        "version": vs,
                    })
            used_slots += added_cohorts

    unclosed_closable_ecos: dict[str, set[str]] = {}
    for c_did, c_pk in closable_pairs:
        if c_pk not in plan_vkeys_by_dep[c_did]:
            unclosed_closable_ecos.setdefault(c_did, set()).add(c_pk[0])

    # ------------------------------------------------------------------
    # Step 3: Zero-slot safe proactive piggybacking onto already-paid non-plain cohorts (Rule 3 verified!).
    # ------------------------------------------------------------------
    if chosen_cohorts:
        cohorts_by_pkg: dict[PkgKey, list[tuple[VersionOrder, str]]] = {}
        for eco, pkg, vk in chosen_cohorts:
            cohorts_by_pkg.setdefault((eco, pkg), []).append((vk, chosen_cohort_spellings[(eco, pkg, vk)]))
        for lst in cohorts_by_pkg.values():
            lst.sort(reverse=True)

        for dep, _, running_vkeys in eligible_deps:
            did = dep["deployment_id"]
            pv = plan_vkeys_by_dep[did]
            blocked_ecos = unclosed_closable_ecos.get(did)
            for pkey, cur_vk in running_vkeys.items():
                if pkey[0] == "plain" or pkey in pv or (did, pkey) in closable_pairs:
                    continue
                if blocked_ecos and pkey[0] in blocked_ecos:
                    continue
                paid_list = cohorts_by_pkg.get(pkey)
                if not paid_list:
                    continue
                ctx = dep_pkg_loss_ctx.get((did, pkey))
                open_mask = ctx[0] if ctx is not None else 0
                mask_map = pkg_adv_info[pkey][2]
                for vk, vs in paid_list:
                    if vk <= cur_vk:
                        break
                    if (mask_map.get(vk, 0) & (~open_mask)) != 0:
                        continue
                    if _find_broken(running_vkeys, pv, {pkey: vk}, releases) is None:
                        pv[pkey] = vk
                        chosen_upgrades.append({
                            "deployment_id": did,
                            "ecosystem": pkey[0],
                            "package": pkey[1],
                            "version": vs,
                        })
                        break

    # ------------------------------------------------------------------
    # Step 4: Phase 2 Spare Slots -> Safe Proactive Upgrades (Rule 3 verified, reliability-weighted!).
    # ------------------------------------------------------------------
    if used_slots < slots:
        pro_cohorts: dict[CohortKey, tuple[str, list[tuple[str, float]]]] = {}
        pro_plain: list[tuple[float, str, PkgKey, VersionOrder, str]] = []

        for dep, gap, running_vkeys in eligible_deps:
            did = dep["deployment_id"]
            crit = dep["criticality"]
            t_mult = team_mult.get(dep["team_id"], 1.0)
            pv = plan_vkeys_by_dep[did]
            blocked_ecos = unclosed_closable_ecos.get(did)
            for pkey, cur_vk in running_vkeys.items():
                if pkey in pv or (did, pkey) in closable_pairs:
                    continue
                if blocked_ecos and pkey[0] in blocked_ecos:
                    continue
                ny = ny_releases.get(pkey, ())
                if not ny or not (cur_vk < ny[-1][0]):
                    continue
                ctx = dep_pkg_loss_ctx.get((did, pkey))
                open_mask = ctx[0] if ctx is not None else 0
                mask_map = pkg_adv_info[pkey][2]

                all_rels = sorted_releases_by_pkg.get(pkey, ())
                cur_idx = -1
                for i, (rvk, _) in enumerate(all_rels):
                    if rvk <= cur_vk:
                        cur_idx = i
                    else:
                        break
                hit_prob = _future_interval_hit_prob(cur_idx, len(all_rels))
                prevalence = len(deps_by_pkg.get(pkey, ())) if deps_by_pkg is not None else 0
                pkg_heat = 1.0 + 0.15 * prevalence + 0.5 * len(pkg_adv_info[pkey][0])
                p_mult = pair_mult.get((did, pkey), 1.0)
                pval = crit * (gap + 1.0) * (hit_prob + 0.05) * pkg_heat * t_mult * p_mult

                for vk, vs in reversed(ny):
                    if vk <= cur_vk:
                        break
                    if (mask_map.get(vk, 0) & (~open_mask)) != 0:
                        continue
                    if _find_broken(running_vkeys, pv, {pkey: vk}, releases) is None:
                        if pkey[0] == "plain":
                            pro_plain.append((pval, did, pkey, vk, vs))
                        else:
                            ck = (pkey[0], pkey[1], vk)
                            entry = pro_cohorts.get(ck)
                            if entry is None:
                                pro_cohorts[ck] = (vs, [(did, pval)])
                            else:
                                entry[1].append((did, pval))
                        break

        pro_plain.sort(key=lambda x: (-x[0], x[1], x[2]))
        plain_i = 0
        pro_cohort_items = list(pro_cohorts.items())

        while used_slots < slots:
            while plain_i < len(pro_plain):
                _, did, pkey, vk, _ = pro_plain[plain_i]
                pv = plan_vkeys_by_dep[did]
                if pkey not in pv and _find_broken(dep_by_id[did][2], pv, {pkey: vk}, releases) is None:
                    break
                plain_i += 1

            best_kind = None
            best_score = 0.0
            best_payload: Any = None

            if plain_i < len(pro_plain):
                best_kind = "plain"
                best_score = pro_plain[plain_i][0]
                best_payload = pro_plain[plain_i]

            for ck, (vs, dep_list) in pro_cohort_items:
                if ck in chosen_cohorts:
                    continue
                eco, pkg, vk = ck
                pkey = (eco, pkg)
                score = 0.0
                valid_deps: list[str] = []
                for did, pval in dep_list:
                    pv = plan_vkeys_by_dep[did]
                    if pkey in pv:
                        continue
                    if _find_broken(dep_by_id[did][2], pv, {pkey: vk}, releases) is None:
                        score += pval
                        valid_deps.append(did)
                if score > best_score:
                    best_kind = "cohort"
                    best_score = score
                    best_payload = (ck, vs, valid_deps)

            if best_kind is None:
                break

            if best_kind == "plain":
                _, did, pkey, vk, vs = best_payload
                plain_i += 1
                plan_vkeys_by_dep[did][pkey] = vk
                chosen_upgrades.append({
                    "deployment_id": did,
                    "ecosystem": pkey[0],
                    "package": pkey[1],
                    "version": vs,
                })
                used_slots += 1
            else:
                ck, vs, valid_deps = best_payload
                eco, pkg, vk = ck
                pkey = (eco, pkg)
                chosen_cohorts.add(ck)
                added = False
                for did in valid_deps:
                    pv = plan_vkeys_by_dep[did]
                    if pkey not in pv and _find_broken(dep_by_id[did][2], pv, {pkey: vk}, releases) is None:
                        pv[pkey] = vk
                        chosen_upgrades.append({
                            "deployment_id": did,
                            "ecosystem": eco,
                            "package": pkg,
                            "version": vs,
                        })
                        added = True
                if added:
                    used_slots += 1

    # ------------------------------------------------------------------
    # Step 5: Phase 3 Exact Rule 4 Completeness Fallback (unaccepted exposures only!).
    # Guarantees `used_slots < slots` ONLY when NO valid single-deployment closing bundle fits.
    # ------------------------------------------------------------------
    if used_slots < slots:
        while used_slots < slots:
            progressed = False
            for dep, _, running_vkeys in eligible_deps:
                if used_slots >= slots:
                    break
                did = dep["deployment_id"]
                pv = plan_vkeys_by_dep[did]
                exps_map = dep_exps_by_pkg[did]
                for pkey, open_on_pkg in exps_map.items():
                    if used_slots >= slots:
                        break
                    if not open_on_pkg or pkey in pv:
                        continue
                    _, unaccepted_mask, _ = dep_pkg_loss_ctx[(did, pkey)]
                    if unaccepted_mask == 0:
                        continue
                    cur_vk = running_vkeys[pkey]
                    mask_map = pkg_adv_info[pkey][2]
                    ny = ny_releases.get(pkey, ())
                    closing_targets = [
                        (vk, vs)
                        for vk, vs in reversed(ny)
                        if vk > cur_vk and (unaccepted_mask & (~mask_map.get(vk, 0))) != 0
                    ]
                    if not closing_targets:
                        continue
                    rem = slots - used_slots
                    for vk, vs in closing_targets:
                        bundle = solve_bundle_for_target(
                            running_vkeys,
                            pv,
                            pkey,
                            vk,
                            vs,
                            rem,
                            chosen_cohorts,
                            node_budget=None,
                        )
                        if bundle is not None:
                            mc = _marginal_slot_cost(bundle, chosen_cohorts)
                            for b_pk, (b_vk, b_vs) in bundle.items():
                                pv[b_pk] = b_vk
                                if b_pk[0] != "plain":
                                    chosen_cohorts.add((b_pk[0], b_pk[1], b_vk))
                                chosen_upgrades.append({
                                    "deployment_id": did,
                                    "ecosystem": b_pk[0],
                                    "package": b_pk[1],
                                    "version": b_vs,
                                })
                            used_slots += mc
                            progressed = True
                            break
            if not progressed:
                break

    return chosen_upgrades
