"""Comprehensive Stage 3 specification, upgrade, durability, and multi-profile world_3 benchmark tests."""
from __future__ import annotations

import importlib.util
import json
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest

STAGE3_DIR = Path(__file__).resolve().parents[1]
if str(STAGE3_DIR) not in sys.path:
    sys.path.insert(0, str(STAGE3_DIR))

from exposure.server import ExposureHTTPServer
from exposure.service import ExposureService


def _start_server(data_dir: Path) -> tuple[ExposureHTTPServer, ExposureService, str, threading.Thread]:
    svc = ExposureService(data_dir)
    srv = ExposureHTTPServer(("127.0.0.1", 0), svc)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    return srv, svc, f"http://127.0.0.1:{port}", thread


def _stop_server(srv: ExposureHTTPServer, svc: ExposureService, thread: threading.Thread) -> None:
    srv.shutdown()
    thread.join(timeout=5)
    srv.server_close()
    svc.close()


def _base_reset() -> dict:
    return {
        "teams": [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3]},
            {"deployment_id": "d3", "team_id": "t1", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }


def _hdr(token: str, key: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {token}"}
    if key is not None:
        h["Idempotency-Key"] = key
    return h


def test_requires_validation_and_via_topologies(tmp_path: Path) -> None:
    srv, svc, url, th = _start_server(tmp_path / "data")
    try:
        with httpx.Client(base_url=url, timeout=5.0) as c:
            assert c.post("/_test/reset", json=_base_reset()).status_code == 204

            # Validation errors on requires: self-req, dup pkg, >10, bad range, extra key
            for i, bad_reqs in enumerate([
                [{"package": "app", "range": {"introduced": None, "fixed": None}}],
                [
                    {"package": "libz", "range": {"introduced": None, "fixed": None}},
                    {"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}},
                ],
                [{"package": f"p{j}", "range": {"introduced": None, "fixed": None}} for j in range(11)],
                [{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}],
                [{"package": "libz", "range": {"introduced": None, "fixed": None}, "ecosystem": "wren"}],
            ]):
                r = c.post(
                    "/releases",
                    headers=_hdr("tok-feed", f"bad-req-{i}"),
                    json={"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0, "requires": bad_reqs},
                )
                assert r.status_code == 422, f"case {i}: {r.status_code} {r.text}"

            # Omitted requires defaults to [] in response; explicit requires=[] is a distinct raw body for idempotency
            r_om = c.post(
                "/releases",
                headers=_hdr("tok-feed", "rel-om"),
                json={"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0},
            )
            assert r_om.status_code == 201 and r_om.json()["release"]["requires"] == []
            r_reuse = c.post(
                "/releases",
                headers=_hdr("tok-feed", "rel-om"),
                json={"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0, "requires": []},
            )
            assert r_reuse.status_code == 409 and r_reuse.json()["error"]["code"] == "idempotency_key_reuse"

            # Build diamond + cycle + unmet-range + cross-ecosystem graph on d1 & d2:
            # Diamond: top-a -> mid1 -> libz, top-a -> mid2 -> libz, top-b -> mid2 -> libz
            # Note: top-b requires mid2 >= 9.0.0 (UNMET range!), yet edge STILL counts for via!
            # Cycle: cyc1 -> cyc2 -> cyc1 (no top-level ancestor -> via == [])
            for k, eco, pkg, ver, reqs in (
                ("r1", "wren", "mid1", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": None}}]),
                ("r2", "wren", "mid2", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": None}}]),
                ("r3", "wren", "top-a", "1.0.0", [
                    {"package": "mid1", "range": {"introduced": None, "fixed": None}},
                    {"package": "mid2", "range": {"introduced": None, "fixed": None}},
                ]),
                ("r4", "wren", "top-b", "1.0.0", [{"package": "mid2", "range": {"introduced": "9.0.0", "fixed": None}}]),
                ("r5", "wren", "cyc1", "1.0.0", [{"package": "cyc2", "range": {"introduced": None, "fixed": None}}]),
                ("r6", "wren", "cyc2", "1.0.0", [{"package": "cyc1", "range": {"introduced": None, "fixed": None}}]),
                ("r7", "crane", "libz", "1.0", []),
            ):
                assert c.post(
                    "/releases",
                    headers=_hdr("tok-feed", k),
                    json={"ecosystem": eco, "package": pkg, "version": ver, "day": 0, "requires": reqs},
                ).status_code == 201

            for k, aid, eco, pkg in (
                ("a1", "A-LIBZ", "wren", "libz"),
                ("a2", "A-CYC", "wren", "cyc1"),
                ("a3", "A-CRANE", "crane", "libz"),
            ):
                assert c.post(
                    "/advisories",
                    headers=_hdr("tok-feed", k),
                    json={
                        "advisory_id": aid,
                        "ecosystem": eco,
                        "package": pkg,
                        "ranges": [{"introduced": None, "fixed": None}],
                        "severity": 50,
                        "likelihood": 100,
                        "day": 0,
                    },
                ).status_code == 201

            assert c.post(
                "/deployments/d1/scans",
                headers=_hdr("tok-scanner", "sc1"),
                json={
                    "day": 0,
                    "packages": [
                        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "mid1", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "mid2", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "top-a", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "top-b", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "cyc1", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "cyc2", "version": "1.0.0"},
                        {"ecosystem": "crane", "package": "libz", "version": "1.0"},
                    ],
                },
            ).status_code == 200

            exps = {e["advisory_id"]: e for e in c.get("/exposures", headers=_hdr("tok-ops")).json()["exposures"]}
            assert exps["A-LIBZ"]["via"] == ["top-a", "top-b"]
            assert exps["A-CYC"]["via"] == []
            assert exps["A-CRANE"]["via"] == ["libz"]
    finally:
        _stop_server(srv, svc, th)


def test_coupled_bundle_spec_example_rule3_and_rule4(tmp_path: Path) -> None:
    """Exact spec Stage 3 example: libz + api + worker at 2 slots (no fit) vs 3 slots (exact 1.1.0 bundle)."""
    srv, svc, url, th = _start_server(tmp_path / "data")
    try:
        with httpx.Client(base_url=url, timeout=5.0) as c:
            assert c.post("/_test/reset", json=_base_reset()).status_code == 204
            rels = [
                ("libz", "1.0.0", []),
                ("libz", "1.1.0", []),
                ("libz", "2.0.0", []),
                ("api", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]),
                ("api", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}]),
                ("worker", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]),
                ("worker", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}]),
            ]
            for i, (pkg, ver, reqs) in enumerate(rels):
                assert c.post(
                    "/releases",
                    headers=_hdr("tok-feed", f"r-{i}"),
                    json={"ecosystem": "wren", "package": pkg, "version": ver, "day": 0, "requires": reqs},
                ).status_code == 201
            assert c.post(
                "/advisories",
                headers=_hdr("tok-feed", "adv1"),
                json={
                    "advisory_id": "A1",
                    "ecosystem": "wren",
                    "package": "libz",
                    "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                    "severity": 90,
                    "likelihood": 900,
                    "day": 0,
                },
            ).status_code == 201
            for did in ("d1", "d2"):
                assert c.post(
                    f"/deployments/{did}/scans",
                    headers=_hdr("tok-scanner", f"sc-{did}"),
                    json={
                        "day": 0,
                        "packages": [
                            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
                        ],
                    },
                ).status_code == 200

            # Day 0 with 2 slots: 3-package bundle cannot fit -> 0 upgrades allowed!
            p0 = c.post("/plans", headers=_hdr("tok-ops", "p0"), json={"day": 0, "slots": 2})
            assert p0.status_code == 201 and p0.json()["plan"]["upgrades"] == []

            # Day 3 with 3 slots: upgrades BOTH d1 AND d2 together to libz 1.1.0, api 2.0.0, worker 2.0.0 in 3 shared slots!
            p3 = c.post("/plans", headers=_hdr("tok-ops", "p3"), json={"day": 3, "slots": 3})
            assert p3.status_code == 201
            ups = {(u["deployment_id"], u["package"], u["version"]) for u in p3.json()["plan"]["upgrades"]}
            assert ups == {
                ("d1", "libz", "1.1.0"), ("d1", "api", "2.0.0"), ("d1", "worker", "2.0.0"),
                ("d2", "libz", "1.1.0"), ("d2", "api", "2.0.0"), ("d2", "worker", "2.0.0"),
            }
    finally:
        _stop_server(srv, svc, th)


def test_as_of_history_gap_days_same_day_crash_and_stage2_upgrade(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    srv, svc, url, th = _start_server(data_dir)
    try:
        with httpx.Client(base_url=url, timeout=5.0) as c:
            assert c.post("/_test/reset", json=_base_reset()).status_code == 204
            for i, ver in enumerate(("1.0.0", "1.1.0", "1.2.0")):
                assert c.post(
                    "/releases",
                    headers=_hdr("tok-feed", f"r-{i}"),
                    json={"package": "libz", "version": ver, "day": 0},
                ).status_code == 201
            # Severity 90 -> fix_by = opened_day + 7
            assert c.post(
                "/advisories",
                headers=_hdr("tok-feed", "a1"),
                json={
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                    "severity": 90,
                    "likelihood": 100,
                    "day": 1,
                },
            ).status_code == 201
            # Day 2: d1 scanned with 1.0.0 -> opens (fix_by = 9); d2 opened & closed SAME day 2!
            assert c.post(
                "/deployments/d1/scans",
                headers=_hdr("tok-scanner", "s1"),
                json={"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
            ).status_code == 200
            assert c.post(
                "/deployments/d2/scans",
                headers=_hdr("tok-scanner", "s2a"),
                json={"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
            ).status_code == 200
            assert c.post(
                "/deployments/d2/scans",
                headers=_hdr("tok-scanner", "s2b"),
                json={"day": 2, "packages": [{"package": "libz", "version": "1.2.0"}]},
            ).status_code == 200
            # Day 12: change d1 criticality to 5, flag A1 exploited on day 12, close d1 on day 15
            assert c.post(
                "/deployments/d1/changes",
                headers=_hdr("tok-ops", "c1"),
                json={"day": 12, "criticality": 5},
            ).status_code == 200
            assert c.post(
                "/advisories/A1/exploited",
                headers=_hdr("tok-feed", "e1"),
                json={"day": 12},
            ).status_code == 200
            assert c.post(
                "/deployments/d1/scans",
                headers=_hdr("tok-scanner", "s1b"),
                json={"day": 15, "packages": [{"package": "libz", "version": "1.2.0"}]},
            ).status_code == 200

            # Validation & precedence checks
            assert c.get("/summary?as_of=16", headers=_hdr("tok-ops")).status_code == 422
            assert c.get("/summary?as_of=-1", headers=_hdr("tok-ops")).status_code == 422
            assert c.get("/summary?known=5", headers=_hdr("tok-ops")).status_code == 422  # zero Stage 4 overshoot
            assert c.get("/deployments/d2?as_of=999", headers=_hdr("tok-t1")).status_code == 404  # 404 before 422
            assert c.get("/deployments/d1?as_of=999", headers=_hdr("tok-t1")).status_code == 422

            # Gap day 10 (no requests on day 10): d1 still criticality=3, NOT exploited yet, OVERDUE (10 > 9)!
            s10 = c.get("/summary?as_of=10", headers=_hdr("tok-ops")).json()
            assert s10 == {"day": 10, "open_exposures": 1, "overdue": 1, "exploited_open": 0, "risk": 3 * 90 * 5}
            # Day 2: d2 opened+closed same day so NOT open at end of day 2!
            e2 = c.get("/exposures?as_of=2", headers=_hdr("tok-ops")).json()["exposures"]
            assert len(e2) == 1 and e2[0]["deployment_id"] == "d1" and e2[0]["overdue"] is False
            # Day 12: criticality=5, exploited=True, overdue=True -> 5 * 90 * 10 * 5
            s12 = c.get("/summary?as_of=12", headers=_hdr("tok-ops")).json()
            assert s12 == {"day": 12, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 5 * 90 * 10 * 5}
            # Day 1: before d1 first scan -> last_scan_day is null, packages is []
            d1_day1 = c.get("/deployments/d1?as_of=1", headers=_hdr("tok-t1")).json()["deployment"]
            assert d1_day1["last_scan_day"] is None and d1_day1["packages"] == [] and d1_day1["criticality"] == 3

            exported_s3 = c.get("/_test/export").json()
    finally:
        _stop_server(srv, svc, th)

    # Crash recovery preserves full as_of history!
    srv2, svc2, url2, th2 = _start_server(data_dir)
    try:
        with httpx.Client(base_url=url2, timeout=5.0) as c:
            assert c.get("/summary?as_of=10", headers=_hdr("tok-ops")).json()["risk"] == 3 * 90 * 5
            assert c.get("/_test/export").json() == exported_s3
    finally:
        _stop_server(srv2, svc2, th2)

    # Live Stage 2 -> Stage 3 upgrade check
    stage2_dir = STAGE3_DIR.parent / "stage-2"
    if not stage2_dir.is_dir():
        return
    spec_s2 = importlib.util.spec_from_file_location(
        "stage2_pkg", stage2_dir / "exposure" / "__init__.py", submodule_search_locations=[str(stage2_dir / "exposure")]
    )
    assert spec_s2 and spec_s2.loader
    mod_pkg = importlib.util.module_from_spec(spec_s2)
    sys.modules["stage2_pkg"] = mod_pkg
    spec_s2.loader.exec_module(mod_pkg)
    s2_svc = importlib.import_module("stage2_pkg.service").ExposureService(tmp_path / "s2-data")
    try:
        s2_svc.handle_reset(json.dumps(_base_reset()).encode())
        st, s2_rel_resp = s2_svc.handle_post_releases(
            ["Bearer tok-feed"],
            ["s2-r1"],
            json.dumps({"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 5}).encode(),
        )
        assert st == 201 and "requires" not in s2_rel_resp["release"]
        _, s2_export = s2_svc.handle_export()
        assert s2_export["version"] == 2 and s2_export["highest_accepted_day"] == 5
    finally:
        s2_svc.close()

    srv3, svc3, url3, th3 = _start_server(tmp_path / "s3-up")
    try:
        with httpx.Client(base_url=url3, timeout=5.0) as c:
            assert c.post("/_test/import", json=s2_export).status_code == 204
            # as_of < imported highest_day (5) -> 422; as_of == 5 -> 200
            assert c.get("/summary?as_of=4", headers=_hdr("tok-ops")).status_code == 422
            assert c.get("/exposures?as_of=4", headers=_hdr("tok-ops")).status_code == 422
            assert c.get("/deployments/d1?as_of=4", headers=_hdr("tok-ops")).status_code == 422
            assert c.get("/summary?as_of=5", headers=_hdr("tok-ops")).status_code == 200
            # Verbatim replay of pre-export Stage 2 idempotency response (no "requires" injected!)
            rep = c.post(
                "/releases",
                headers=_hdr("tok-feed", "s2-r1"),
                json={"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 5},
            )
            assert rep.status_code == 201 and rep.json() == s2_rel_resp and "requires" not in rep.json()["release"]
    finally:
        _stop_server(srv3, svc3, th3)


def test_world_3_multi_profile_benchmark(tmp_path: Path) -> None:
    """Verify zero rule breaks, past() audit, latency, and strong scores across standard/shared/staggered + largest()."""
    test_dir = Path(r"C:\Users\Administrator\Downloads\DF-2026\starfield-buildathon-2026\challenges\exposure\test")
    if not test_dir.is_dir():
        pytest.skip("challenge test checkout not present")
    if str(test_dir) not in sys.path:
        sys.path.insert(0, str(test_dir))
    import world_3 as sim

    def _run_http(quarter: dict, url: str) -> tuple[int, float, int]:
        http = sim.Http(url)
        played = sim.World(quarter, http)
        loss = played.play().loss
        sim.audit(played)
        slowest, calls = http.slowest, http.calls
        http.close()
        return loss, slowest, calls

    def _run_baseline_mem(quarter: dict) -> int:
        from exposure.planner import _find_broken, _marginal_slot_cost
        from exposure.service import ExposureService, compute_via_map
        from exposure.versions import parse_version_order, version_in_compiled_ranges

        # Use an in-process service wrapper overriding ONLY /plans with the exact Stage 3 starting policy.
        svc_i = ExposureService(tmp_path / f"base-{time.time_ns()}")

        class BaseAdapter:
            def reset(self, body: dict) -> None:
                svc_i.handle_reset(json.dumps(body).encode())

            def get(self, path: str, token: str, **params) -> dict:
                auth = [f"Bearer {token}"]
                q = [(k, str(v)) for k, v in params.items()]
                if path == "/summary":
                    return svc_i.handle_get_summary(auth, q)[1]
                if path == "/exposures":
                    return svc_i.handle_get_exposures(auth, q)[1]
                if path.startswith("/deployments/"):
                    return svc_i.handle_get_deployment(path.split("/")[2], auth, q)[1]
                if path.startswith("/advisories/"):
                    return svc_i.handle_get_advisory(path.split("/")[2], auth)[1]
                raise AssertionError(path)

            def post(self, path: str, token: str, body: dict, key: str) -> tuple[int, dict]:
                auth = [f"Bearer {token}"]
                idem = [key]
                raw = json.dumps(body).encode()
                if path == "/plans":
                    day, slots = body["day"], body["slots"]
                    dow = day % 7
                    cands = []
                    for did, held in svc_i.exposures_by_dep.items():
                        dep = svc_i.deployments[did]
                        if dow not in dep["windows_set"] or any(s <= day <= u for s, u in svc_i.freezes_by_dep[did]):
                            continue
                        for aid, e in held.items():
                            adv = svc_i.advisories[aid]
                            w = sim.weight(dep["criticality"], adv["severity"], adv["exploited_day"], day, e["fix_by"])
                            cands.append((-w, did, aid, e["ecosystem"], e["package"], e["version"]))
                    cands.sort()

                    ups = []
                    plan_vk = {d: {} for d in svc_i.deployments}
                    run_vk = {
                        d: {pk: parse_version_order(pk[0], v) for pk, v in dep["packages"].items()}
                        for d, dep in svc_i.deployments.items()
                    }
                    used_cohorts: set = set()
                    taken = 0

                    def _find_min_bundle(did, pkey, cur_vk, adv, rem):
                        # BFS by bundle size (fewest upgrades first, as spec starting policy states)
                        from collections import deque
                        ny_cache = {}
                        def ny(pk):
                            if pk not in ny_cache:
                                ny_cache[pk] = [
                                    (vk, vs) for vk, vs in svc_i.sorted_releases_by_pkg.get(pk, ())
                                    if svc_i.releases[(pk[0], pk[1], vk)]["yanked_day"] is None
                                ]
                            return ny_cache[pk]

                        targets = [
                            (vk, vs) for vk, vs in ny(pkey)
                            if vk > cur_vk and not version_in_compiled_ranges(vk, adv["compiled_ranges"])
                        ]
                        q_bfs = deque()
                        seen = set()
                        for vk, vs in targets:
                            st = frozenset({(pkey, vk)})
                            seen.add(st)
                            q_bfs.append(({pkey: (vk, vs)}, {pkey: vk}))
                        while q_bfs:
                            chosen, ch_vk = q_bfs.popleft()
                            mc = _marginal_slot_cost(chosen, used_cohorts)
                            if mc > rem:
                                continue
                            prob = _find_broken(run_vk[did], plan_vk[did], ch_vk, svc_i.releases)
                            if prob is None:
                                return chosen, mc
                            holder, dep_k, intro, fixed = prob
                            dep_fixed = dep_k not in run_vk[did] or dep_k in chosen or dep_k in plan_vk[did]
                            dep_after = ch_vk.get(dep_k, plan_vk[did].get(dep_k, run_vk[did].get(dep_k)))
                            opts = []
                            if not dep_fixed:
                                for dv, dvs in ny(dep_k):
                                    if dv > run_vk[did][dep_k] and (intro is None or dv >= intro) and (fixed is None or dv < fixed):
                                        opts.append((dep_k, dv, dvs))
                            if holder not in chosen and holder not in plan_vk[did]:
                                for hv, hvs in ny(holder):
                                    if hv <= run_vk[did][holder]:
                                        continue
                                    if dep_fixed:
                                        hrel = svc_i.releases[(holder[0], holder[1], hv)]
                                        ok = True
                                        for rdep, (ri, rf) in hrel["compiled_requires"]:
                                            if rdep == dep_k:
                                                ok = dep_after is not None and (ri is None or dep_after >= ri) and (rf is None or dep_after < rf)
                                                break
                                        if not ok:
                                            continue
                                    opts.append((holder, hv, hvs))
                            for pk2, vk2, vs2 in opts:
                                nxt_vk = {**ch_vk, pk2: vk2}
                                st = frozenset(nxt_vk.items())
                                if st not in seen:
                                    seen.add(st)
                                    q_bfs.append(({**chosen, pk2: (vk2, vs2)}, nxt_vk))
                        return None, 0

                    while True:
                        added = False
                        for _, did, aid, eco, pkg, cur_v in cands:
                            pk = (eco, pkg)
                            if pk in plan_vk[did]:
                                continue
                            adv = svc_i.advisories[aid]
                            cv = parse_version_order(eco, cur_v)
                            for vk, vs in svc_i.sorted_releases_by_pkg.get(pk, ()):
                                if vk <= cv or svc_i.releases[(eco, pkg, vk)]["yanked_day"] is not None:
                                    continue
                                if version_in_compiled_ranges(vk, adv["compiled_ranges"]):
                                    continue
                                extra = 0 if (eco != "plain" and (eco, pkg, vk) in used_cohorts) else 1
                                if taken + extra > slots:
                                    continue
                                if _find_broken(run_vk[did], plan_vk[did], {pk: vk}, svc_i.releases) is None:
                                    plan_vk[did][pk] = vk
                                    if eco != "plain":
                                        used_cohorts.add((eco, pkg, vk))
                                    taken += extra
                                    ups.append({"deployment_id": did, "ecosystem": eco, "package": pkg, "version": vs})
                                    added = True
                                    break
                        if added:
                            continue
                        # Walk added nothing -> try fewest-upgrade bundle for first closable exposure
                        bundle_added = False
                        for _, did, aid, eco, pkg, cur_v in cands:
                            pk = (eco, pkg)
                            if pk in plan_vk[did]:
                                continue
                            b, mc = _find_min_bundle(did, pk, parse_version_order(eco, cur_v), svc_i.advisories[aid], slots - taken)
                            if b is not None:
                                for bpk, (bvk, bvs) in b.items():
                                    plan_vk[did][bpk] = bvk
                                    if bpk[0] != "plain":
                                        used_cohorts.add((bpk[0], bpk[1], bvk))
                                    ups.append({"deployment_id": did, "ecosystem": bpk[0], "package": bpk[1], "version": bvs})
                                taken += mc
                                bundle_added = True
                                break
                        if not bundle_added:
                            break
                    plan_obj = {"day": day, "slots": slots, "upgrades": ups}
                    svc_i._apply_plan(plan_obj)
                    return 201, {"plan": plan_obj}
                if path == "/releases":
                    return svc_i.handle_post_releases(auth, idem, raw)
                if path == "/yanks":
                    return svc_i.handle_post_yanks(auth, idem, raw)
                if path == "/freezes":
                    return svc_i.handle_post_freezes(auth, idem, raw)
                if path == "/advisories":
                    return svc_i.handle_post_advisories(auth, idem, raw)
                if path == "/tokens":
                    return svc_i.handle_post_tokens(auth, idem, raw)
                if path.endswith("/exploited"):
                    return svc_i.handle_post_advisory_exploited(path.split("/")[2], auth, idem, raw)
                if path.endswith("/scans"):
                    return svc_i.handle_post_scan(path.split("/")[2], auth, idem, raw)
                if path.endswith("/changes"):
                    return svc_i.handle_post_change(path.split("/")[2], auth, idem, raw)
                raise AssertionError(path)

        # Disable fsync inside baseline-only reference to keep benchmark fast on Windows NTFS
        svc_i.store.sync = lambda _lsn: None  # type: ignore[method-assign]
        try:
            return sim.World(quarter, BaseAdapter()).play().loss
        finally:
            svc_i.close()

    srv, svc, url, th = _start_server(tmp_path / "sim3-data")
    try:
        results = []
        for profile in ("standard", "shared", "staggered"):
            q = sim.make_quarter(1, profile=profile)
            base_loss = _run_baseline_mem(q)
            our_loss, slowest, calls = _run_http(q, url)
            score = round(100.0 * (base_loss - our_loss) / base_loss, 1)
            results.append((profile, base_loss, our_loss, score, round(slowest, 3), calls))
            assert our_loss < base_loss, f"{profile}: {our_loss} >= {base_loss}"
            assert slowest < 1.0, f"{profile}: slowest {slowest:.3f}s >= 1.0s"
        print(f"\nStage 3 Multi-Profile Benchmark (profile, base, ours, score%, slowest_s, calls): {results}")
    finally:
        _stop_server(srv, svc, th)
