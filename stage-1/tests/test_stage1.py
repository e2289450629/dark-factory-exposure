"""Comprehensive local specification, durability, concurrency, and simulation tests for Stage 1."""
from __future__ import annotations

import concurrent.futures
import json
import os
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest

STAGE1_DIR = Path(__file__).resolve().parents[1]
if str(STAGE1_DIR) not in sys.path:
    sys.path.insert(0, str(STAGE1_DIR))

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
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [3, 0]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3]},
            {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6]},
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


def test_precedence_and_strict_validation(tmp_path: Path) -> None:
    srv, svc, url, th = _start_server(tmp_path / "data")
    try:
        with httpx.Client(base_url=url, timeout=5.0) as c:
            assert c.get("/health").status_code == 200
            # Before reset: 401 on authenticated endpoints
            r = c.get("/summary", headers=_hdr("tok-ops"))
            assert r.status_code == 401 and r.json()["error"]["code"] == "unauthenticated"

            # Invalid reset changes nothing
            bad = _base_reset()
            bad["extra"] = 1
            r = c.post("/_test/reset", json=bad)
            assert r.status_code == 422 and r.json()["error"]["code"] == "validation_failed"
            assert c.get("/summary", headers=_hdr("tok-ops")).status_code == 401

            # Duplicate token in reset -> 422
            bad_dup = _base_reset()
            bad_dup["teams"][1]["token"] = "tok-feed"
            assert c.post("/_test/reset", json=bad_dup).status_code == 422

            # Valid reset
            assert c.post("/_test/reset", json=_base_reset()).status_code == 204

            # Preserve exact windows order
            d1 = c.get("/deployments/d1", headers=_hdr("tok-t1")).json()["deployment"]
            assert d1["windows"] == [3, 0]
            assert d1["last_scan_day"] is None

            # Precedence: 401 > 403 > 404 > 422 > idempotency > stale_time > state
            # 1) No token + bad body -> 401
            r = c.post("/releases", content=b"{bad json")
            assert r.status_code == 401 and r.json()["error"]["code"] == "unauthenticated"
            # 2) Wrong role + missing path ID + bad body -> 403
            r = c.post("/advisories/missing/exploited", headers=_hdr("tok-ops"), content=b"{bad")
            assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden"
            # 3) Right role + missing path ID + missing Idempotency-Key + bad body -> 404
            r = c.post("/advisories/missing/exploited", headers=_hdr("tok-feed"), content=b"{bad")
            assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
            # Team viewing another team's deployment -> 404 not 403
            r = c.get("/deployments/d2", headers=_hdr("tok-t1"))
            assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
            # Strict types: bool as int, float as int, duplicate keys, NaN, extra nested field -> 422
            for payload in (
                b'{"package":"libz","version":"1.0.0","day":true}',
                b'{"package":"libz","version":"1.0.0","day":1.0}',
                b'{"package":"libz","version":"01.0.0","day":0}',
                b'{"package":"libz","version":"1.0.0","day":0,"day":0}',
                b'{"package":"libz","version":"1.0.0","day":NaN}',
                b'{"package":"libz","version":"1.0.0","day":0,"extra":1}',
            ):
                r = c.post("/releases", headers=_hdr("tok-feed", "k-val"), content=payload)
                assert r.status_code == 422 and r.json()["error"]["code"] == "validation_failed"

            # Range validation: introduced == fixed or introduced > fixed -> 422; null/null -> 201
            r = c.post(
                "/advisories",
                headers=_hdr("tok-feed", "k-adv-bad1"),
                json={
                    "advisory_id": "A-BAD",
                    "package": "libz",
                    "ranges": [{"introduced": "1.10.0", "fixed": "1.9.0"}],
                    "severity": 50,
                    "likelihood": 100,
                    "day": 0,
                },
            )
            assert r.status_code == 422
            r = c.post(
                "/advisories",
                headers=_hdr("tok-feed", "k-adv-all"),
                json={
                    "advisory_id": "A-ALL",
                    "package": "libz",
                    "ranges": [{"introduced": None, "fixed": None}],
                    "severity": 90,
                    "likelihood": 500,
                    "day": 2,
                },
            )
            assert r.status_code == 201

            # Step 4 failure must NOT consume idempotency key!
            r = c.post(
                "/releases",
                headers=_hdr("tok-feed", "k-val"),
                json={"package": "libz", "version": "1.0.0", "day": 2},
            )
            assert r.status_code == 201

            # Step 6 stale_time (day 1 < 2) MUST be stored for idempotency replay!
            r = c.post(
                "/releases",
                headers=_hdr("tok-feed", "k-stale"),
                json={"package": "libz", "version": "1.1.0", "day": 1},
            )
            assert r.status_code == 409 and r.json()["error"]["code"] == "stale_time"
            # Replay same key/body -> same 409 stale_time
            r2 = c.post(
                "/releases",
                headers=_hdr("tok-feed", "k-stale"),
                json={"day": 1, "version": "1.1.0", "package": "libz"},
            )
            assert r2.status_code == 409 and r2.json() == r.json()
            # Reuse same key with different body -> 409 idempotency_key_reuse, without clobbering!
            r3 = c.post(
                "/releases",
                headers=_hdr("tok-feed", "k-stale"),
                json={"package": "libz", "version": "1.2.0", "day": 2},
            )
            assert r3.status_code == 409 and r3.json()["error"]["code"] == "idempotency_key_reuse"
            # Original replay still works!
            r4 = c.post(
                "/releases",
                headers=_hdr("tok-feed", "k-stale"),
                json={"package": "libz", "version": "1.1.0", "day": 1},
            )
            assert r4.status_code == 409 and r4.json() == r.json()
    finally:
        _stop_server(srv, svc, th)


def test_token_rotation_exposure_lifecycle_crash_and_export(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    srv, svc, url, th = _start_server(data_dir)
    try:
        with httpx.Client(base_url=url, timeout=5.0) as c:
            assert c.post("/_test/reset", json=_base_reset()).status_code == 204
            for i, ver in enumerate(("1.0.0", "1.1.0", "1.2.0")):
                assert (
                    c.post(
                        "/releases",
                        headers=_hdr("tok-feed", f"rel-{i}"),
                        json={"package": "libz", "version": ver, "day": 0},
                    ).status_code
                    == 201
                )

            # Rotate feed token; old token becomes 401; new token keeps feed's idempotency keys!
            rot = c.post(
                "/tokens",
                headers=_hdr("tok-ops", "rot-1"),
                json={"role": "feed", "token": "tok-feed-2", "day": 1},
            )
            assert rot.status_code == 200
            assert rot.json() == {"token": {"role": "feed", "day": 1}}
            assert "token" not in rot.json()["token"]
            assert (
                c.post(
                    "/releases",
                    headers=_hdr("tok-feed", "rel-old"),
                    json={"package": "libz", "version": "1.3.0", "day": 1},
                ).status_code
                == 401
            )
            # Replay rel-0 (day 0 < highest 1!) with NEW feed token -> still replays 201 BEFORE stale_time!
            rep = c.post(
                "/releases",
                headers=_hdr("tok-feed-2", "rel-0"),
                json={"package": "libz", "version": "1.0.0", "day": 0},
            )
            assert rep.status_code == 201 and rep.json()["release"]["version"] == "1.0.0"

            # Reusing historical token tok-feed -> 409 token_taken
            taken = c.post(
                "/tokens",
                headers=_hdr("tok-ops", "rot-taken"),
                json={"role": "scanner", "token": "tok-feed", "day": 1},
            )
            assert taken.status_code == 409 and taken.json()["error"]["code"] == "token_taken"
            # Rotating ops role -> 422
            assert (
                c.post(
                    "/tokens",
                    headers=_hdr("tok-ops", "rot-ops"),
                    json={"role": "ops", "token": "tok-ops-2", "day": 1},
                ).status_code
                == 422
            )

            # Publish advisory covering [1.0.0, 1.2.0), severity 75 (+30 days)
            assert (
                c.post(
                    "/advisories",
                    headers=_hdr("tok-feed-2", "adv-1"),
                    json={
                        "advisory_id": "A1",
                        "package": "libz",
                        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                        "severity": 75,
                        "likelihood": 200,
                        "day": 2,
                    },
                ).status_code
                == 201
            )
            # Scan d1 running 1.0.0 on day 3 -> opens exposure with opened_day=3, fix_by=33
            assert (
                c.post(
                    "/deployments/d1/scans",
                    headers=_hdr("tok-scanner", "sc-1"),
                    json={"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]},
                ).status_code
                == 200
            )
            # Bump d1 to 1.1.0 (still vulnerable!) on day 5 -> version updates, opened_day & fix_by UNCHANGED!
            assert (
                c.post(
                    "/deployments/d1/scans",
                    headers=_hdr("tok-scanner", "sc-2"),
                    json={"day": 5, "packages": [{"package": "libz", "version": "1.1.0"}]},
                ).status_code
                == 200
            )
            exps = c.get("/exposures", headers=_hdr("tok-t1")).json()["exposures"]
            assert len(exps) == 1
            assert exps[0]["version"] == "1.1.0"
            assert exps[0]["opened_day"] == 3 and exps[0]["fix_by"] == 33

            # Close exposure (1.2.0) on day 6, then reopen (1.0.0) on day 8 -> NEW opened_day=8, fix_by=38
            assert (
                c.post(
                    "/deployments/d1/scans",
                    headers=_hdr("tok-scanner", "sc-3"),
                    json={"day": 6, "packages": [{"package": "libz", "version": "1.2.0"}]},
                ).status_code
                == 200
            )
            assert c.get("/exposures", headers=_hdr("tok-t1")).json()["exposures"] == []
            assert (
                c.post(
                    "/deployments/d1/scans",
                    headers=_hdr("tok-scanner", "sc-4"),
                    json={"day": 8, "packages": [{"package": "libz", "version": "1.0.0"}]},
                ).status_code
                == 200
            )
            exps = c.get("/exposures", headers=_hdr("tok-t1")).json()["exposures"]
            assert exps[0]["opened_day"] == 8 and exps[0]["fix_by"] == 38

            # Change criticality on day 40 -> exposure becomes overdue (40 > 38), fix_by stays 38
            assert (
                c.post(
                    "/deployments/d1/changes",
                    headers=_hdr("tok-ops", "ch-1"),
                    json={"day": 40, "criticality": 5},
                ).status_code
                == 200
            )
            summary = c.get("/summary", headers=_hdr("tok-ops")).json()
            assert summary == {"day": 40, "open_exposures": 1, "overdue": 1, "exploited_open": 0, "risk": 5 * 75 * 5}

            exported_before = c.get("/_test/export").json()
    finally:
        _stop_server(srv, svc, th)

    # Simulate torn WAL tail (as if SIGKILL happened mid-write) and restart from disk!
    with open(data_dir / "wal.log", "ab") as f:
        f.write(b"EXW1\x00\x00\x00\x99partial-garbage")

    srv2, svc2, url2, th2 = _start_server(data_dir)
    try:
        with httpx.Client(base_url=url2, timeout=5.0) as c:
            exported_after = c.get("/_test/export").json()
            assert exported_after == exported_before
            # Verify idempotency replay survives restart + token rotation!
            rep = c.post(
                "/releases",
                headers=_hdr("tok-feed-2", "rel-0"),
                json={"package": "libz", "version": "1.0.0", "day": 0},
            )
            assert rep.status_code == 201

            # Foreign import rejected with 422, changing nothing
            assert c.post("/_test/import", json={"hello": "world"}).status_code == 422
            assert c.get("/_test/export").json() == exported_before

            # Reset and re-import exported_before
            assert c.post("/_test/reset", json=_base_reset()).status_code == 204
            assert c.get("/summary", headers=_hdr("tok-ops")).json()["open_exposures"] == 0
            assert c.post("/_test/import", json=exported_before).status_code == 204
            assert c.get("/_test/export").json() == exported_before
    finally:
        _stop_server(srv2, svc2, th2)


def test_concurrency_50_in_flight(tmp_path: Path) -> None:
    srv, svc, url, th = _start_server(tmp_path / "data")
    try:
        with httpx.Client(base_url=url, timeout=5.0) as c:
            assert c.post("/_test/reset", json=_base_reset()).status_code == 204

        def worker(i: int) -> tuple[int, float]:
            t0 = time.monotonic()
            with httpx.Client(base_url=url, timeout=1.0) as c:
                r = c.post(
                    "/releases",
                    headers=_hdr("tok-feed", f"conc-{i}"),
                    json={"package": "libz", "version": f"1.{i}.0", "day": 0},
                )
                return r.status_code, time.monotonic() - t0

        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            results = list(pool.map(worker, range(50)))
        assert all(status == 201 for status, _ in results)
        max_lat = max(lat for _, lat in results)
        assert max_lat < 1.0, f"slowest concurrent request took {max_lat:.3f}s"
    finally:
        _stop_server(srv, svc, th)


def test_exposures_pagination_changes_and_plans_edge_cases(tmp_path: Path) -> None:
    srv, svc, url, th = _start_server(tmp_path / "data")
    try:
        with httpx.Client(base_url=url, timeout=5.0) as c:
            assert c.post("/_test/reset", json=_base_reset()).status_code == 204
            for i, ver in enumerate(("1.0.0", "1.1.0", "1.2.0")):
                assert c.post(
                    "/releases",
                    headers=_hdr("tok-feed", f"r-{i}"),
                    json={"package": "libz", "version": ver, "day": 0},
                ).status_code == 201
            for aid in ("A1", "A2", "A3"):
                assert c.post(
                    "/advisories",
                    headers=_hdr("tok-feed", f"a-{aid}"),
                    json={
                        "advisory_id": aid,
                        "package": "libz",
                        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                        "severity": 50,
                        "likelihood": 100,
                        "day": 0,
                    },
                ).status_code == 201
            for did in ("d1", "d2", "d3"):
                assert c.post(
                    f"/deployments/{did}/scans",
                    headers=_hdr("tok-scanner", f"s-{did}"),
                    json={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
                ).status_code == 200

            # Query validation errors -> 422
            for bad_q in ("limit=0", "limit=501", "limit=abc", "limit=", "after=bad", "after=a/b/c", "after=", "foo=bar"):
                r = c.get(f"/exposures?{bad_q}", headers=_hdr("tok-ops"))
                assert r.status_code == 422 and r.json()["error"]["code"] == "validation_failed", bad_q

            # Unknown or other-team deployment_id -> 404
            assert c.get("/exposures?deployment_id=nope", headers=_hdr("tok-ops")).status_code == 404
            assert c.get("/exposures?deployment_id=d2", headers=_hdr("tok-t1")).status_code == 404

            # Cursor pagination as ops with limit=2 over 9 exposures
            collected = []
            after = None
            while True:
                params = {"limit": 2}
                if after:
                    params["after"] = after
                r = c.get("/exposures", headers=_hdr("tok-ops"), params=params)
                assert r.status_code == 200
                body = r.json()
                collected.extend((e["deployment_id"], e["advisory_id"]) for e in body["exposures"])
                if not body["has_more"]:
                    break
                last = body["exposures"][-1]
                after = f"{last['deployment_id']}/{last['advisory_id']}"
            assert collected == [(d, a) for d in ("d1", "d2", "d3") for a in ("A1", "A2", "A3")]

            # Team t1 sees only d1 and d3 (6 exposures)
            t1_rows = c.get("/exposures", headers=_hdr("tok-t1")).json()["exposures"]
            assert len(t1_rows) == 6 and all(e["deployment_id"] in ("d1", "d3") for e in t1_rows)

            # Changes validation & windows order preservation
            assert c.post("/deployments/d1/changes", headers=_hdr("tok-ops", "c-bad"), json={"day": 1}).status_code == 422
            r = c.post(
                "/deployments/d1/changes",
                headers=_hdr("tok-ops", "c-ok"),
                json={"day": 1, "windows": [5, 2, 1]},
            )
            assert r.status_code == 200 and r.json()["deployment"]["windows"] == [5, 2, 1]

            # Plans: slots=0 valid, duplicate day -> 409 already_planned, slots=1001 -> 422
            assert c.post("/plans", headers=_hdr("tok-ops", "p-bad"), json={"day": 1, "slots": 1001}).status_code == 422
            p0 = c.post("/plans", headers=_hdr("tok-ops", "p-0"), json={"day": 1, "slots": 0})
            assert p0.status_code == 201 and p0.json()["plan"]["upgrades"] == []
            pdup = c.post("/plans", headers=_hdr("tok-ops", "p-dup"), json={"day": 1, "slots": 1})
            assert pdup.status_code == 409 and pdup.json()["error"]["code"] == "already_planned"
    finally:
        _stop_server(srv, svc, th)


def test_world_1_benchmark_beats_starting_policy(tmp_path: Path) -> None:
    """Run multiple world_1 seeded quarters + largest() volume and compare against §14 starting policy."""
    test_dir = Path(r"C:\Users\Administrator\Downloads\DF-2026\starfield-buildathon-2026\challenges\exposure\test")
    if not test_dir.is_dir():
        pytest.skip("challenge test checkout not present")
    if str(test_dir) not in sys.path:
        sys.path.insert(0, str(test_dir))
    import world_1 as sim

    class BaselineService:
        """Exact §14 starting policy running in-process for fair apples-to-apples comparison."""

        def __init__(self) -> None:
            self.inner = ExposureService(tmp_path / "baseline-unused")

        def reset(self, body: dict) -> None:
            self.inner.handle_reset(json.dumps(body).encode())

        def get(self, path: str, token: str, **params) -> dict:
            auth = [f"Bearer {token}"]
            if path == "/summary":
                _, b = self.inner.handle_get_summary(auth)
                return b
            if path == "/exposures":
                q = [(k, str(v)) for k, v in params.items()]
                _, b = self.inner.handle_get_exposures(auth, q)
                return b
            if path.startswith("/deployments/"):
                _, b = self.inner.handle_get_deployment(path.split("/")[2], auth)
                return b
            if path.startswith("/advisories/"):
                _, b = self.inner.handle_get_advisory(path.split("/")[2], auth)
                return b
            raise AssertionError(path)

        def post(self, path: str, token: str, body: dict, key: str) -> tuple[int, dict]:
            auth = [f"Bearer {token}"]
            idem = [key]
            raw = json.dumps(body).encode()
            if path == "/plans":
                # Implement exact §14 starting policy
                day, slots = body["day"], body["slots"]
                svc_i = self.inner
                dow = day % 7
                cands = []
                for dep_id, held in svc_i.exposures_by_dep.items():
                    dep = svc_i.deployments[dep_id]
                    if dow not in dep["windows_set"]:
                        continue
                    for aid, exp in held.items():
                        adv = svc_i.advisories[aid]
                        pkg = exp["package"]
                        cur_v = sim.version(exp["version"])
                        rels = svc_i.sorted_releases_by_pkg.get(pkg, [])
                        closer = None
                        for vt, vs in rels:
                            if vt > cur_v and not sim.inside(vs, adv["ranges"]):
                                closer = vs
                                break
                        if closer is not None:
                            w = sim.weight(dep["criticality"], adv["severity"], adv["exploited_day"], day, exp["fix_by"])
                            cands.append((-w, dep_id, aid, pkg, closer))
                cands.sort()
                upgrades = []
                used = set()
                for _, dep_id, _, pkg, closer in cands:
                    if len(upgrades) >= slots:
                        break
                    if (dep_id, pkg) in used:
                        continue
                    used.add((dep_id, pkg))
                    upgrades.append({"deployment_id": dep_id, "package": pkg, "version": closer})
                plan_obj = {"day": day, "slots": slots, "upgrades": upgrades}
                svc_i._apply_plan(plan_obj)
                return 201, {"plan": plan_obj}
            if path == "/releases":
                return self.inner.handle_post_releases(auth, idem, raw)
            if path == "/advisories":
                return self.inner.handle_post_advisories(auth, idem, raw)
            if path == "/tokens":
                return self.inner.handle_post_tokens(auth, idem, raw)
            if path.endswith("/exploited"):
                return self.inner.handle_post_advisory_exploited(path.split("/")[2], auth, idem, raw)
            if path.endswith("/scans"):
                return self.inner.handle_post_scan(path.split("/")[2], auth, idem, raw)
            if path.endswith("/changes"):
                return self.inner.handle_post_change(path.split("/")[2], auth, idem, raw)
            raise AssertionError(path)

    srv, svc, url, th = _start_server(tmp_path / "sim-data")
    try:
        scores = []
        for seed in (1, 2, 3):
            q = sim.make_quarter(seed)
            base_svc = BaselineService()
            base_world = sim.World(q, base_svc)
            base_loss = base_world.play().loss
            base_svc.inner.close()

            http = sim.Http(url)
            played = sim.World(q, http)
            our_loss = played.play().loss
            sim.audit(played)
            score = round(100.0 * (base_loss - our_loss) / base_loss, 1)
            scores.append((seed, base_loss, our_loss, score, http.slowest, http.calls))
            http.close()
            assert our_loss < base_loss, f"seed {seed}: our_loss {our_loss} >= base_loss {base_loss}"
            assert http.slowest < 1.0, f"seed {seed}: slowest {http.slowest:.3f}s >= 1.0s"

        # Largest max-volume quarter check (300 deps, 100 pkgs, 600 advisories, 180 days)
        q_max = sim.make_quarter(99, **sim.largest())
        http_max = sim.Http(url)
        played_max = sim.World(q_max, http_max)
        played_max.play()
        sim.audit(played_max)
        assert http_max.slowest < 1.0, f"largest() slowest {http_max.slowest:.3f}s >= 1.0s"
        print(f"\nBenchmark scores (seed, base_loss, our_loss, score%, slowest_s, calls): {scores}")
        print(f"Max volume largest(): loss={played_max.result.loss}, calls={http_max.calls}, slowest={http_max.slowest:.3f}s")
        http_max.close()
    finally:
        _stop_server(srv, svc, th)
