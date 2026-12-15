"""Comprehensive Stage 4 unit, spec, upgrade, crash-recovery, and world_4 benchmark tests."""
from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
from pathlib import Path

import httpx
import pytest

STAGE4_DIR = Path(__file__).resolve().parents[1]
STAGE3_DIR = STAGE4_DIR.parent / "stage-3"
CHALLENGE_TEST_DIR = Path(r"C:\Users\Administrator\Downloads\DF-2026\starfield-buildathon-2026\challenges\exposure\test")
if str(STAGE4_DIR) not in sys.path:
    sys.path.insert(0, str(STAGE4_DIR))
if str(CHALLENGE_TEST_DIR) not in sys.path:
    sys.path.insert(0, str(CHALLENGE_TEST_DIR))

from exposure.server import ExposureHTTPServer  # noqa: E402
from exposure.service import ExposureService  # noqa: E402


class RunningService:
    def __init__(self, data_dir: Path):
        self.data_dir = data_dir
        self.svc = ExposureService(data_dir)
        self.server = ExposureHTTPServer(("127.0.0.1", 0), self.svc)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.svc.close()
        self.thread.join(timeout=5)


@pytest.fixture()
def live_srv(tmp_path: Path):
    srv = RunningService(tmp_path / "data")
    try:
        yield srv
    finally:
        srv.stop()


def _reset_basic(client: httpx.Client) -> dict[str, str]:
    tokens = {
        "feed": "feed-tok",
        "scanner": "scan-tok",
        "ops": "ops-tok",
        "t1": "t1-tok",
        "t2": "t2-tok",
    }
    r = client.post(
        "/_test/reset",
        json={
            "teams": [
                {"team_id": "t1", "token": tokens["t1"]},
                {"team_id": "t2", "token": tokens["t2"]},
            ],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
                {"deployment_id": "d2", "team_id": "t2", "criticality": 2, "windows": [0, 2, 4, 6]},
            ],
            "feed_token": tokens["feed"],
            "scanner_token": tokens["scanner"],
            "ops_token": tokens["ops"],
        },
    )
    assert r.status_code == 204
    return tokens


def _hdr(token: str, key: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {token}"}
    if key is not None:
        h["Idempotency-Key"] = key
    return h


def test_amendments_withdrawals_and_dynamic_fix_by(live_srv: RunningService):
    with httpx.Client(base_url=live_srv.url) as c:
        tok = _reset_basic(c)
        # Release 1.0.0, 1.1.0, 1.2.0
        for i, ver in enumerate(("1.0.0", "1.1.0", "1.2.0")):
            r = c.post("/releases", headers=_hdr(tok["feed"], f"rel-{i}"), json={"package": "libz", "version": ver, "day": 0})
            assert r.status_code == 201
        # d1 runs 1.0.0, d2 runs 1.1.0
        assert c.post("/deployments/d1/scans", headers=_hdr(tok["scanner"], "s1"), json={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}).status_code == 200
        assert c.post("/deployments/d2/scans", headers=_hdr(tok["scanner"], "s2"), json={"day": 0, "packages": [{"package": "libz", "version": "1.1.0"}]}).status_code == 200

        # Publish A1 covering [1.0.0, 1.1.0) with severity 40 (SLA 30d -> fix_by 32) on day 2
        r = c.post(
            "/advisories",
            headers=_hdr(tok["feed"], "adv1"),
            json={
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                "severity": 40,
                "likelihood": 100,
                "day": 2,
            },
        )
        assert r.status_code == 201
        adv = r.json()["advisory"]
        assert adv["amended_day"] is None and adv["withdrawn_day"] is None

        # Validation: amendment with neither ranges nor severity -> 422; unknown adv -> 404; wrong role -> 403
        assert c.post("/advisories/A1/amendments", headers=_hdr(tok["ops"], "a0"), json={"day": 5, "severity": 80}).status_code == 403
        assert c.post("/advisories/NOPE/amendments", headers=_hdr(tok["feed"], "a1"), json={"day": 5, "severity": 80}).status_code == 404
        assert c.post("/advisories/A1/amendments", headers=_hdr(tok["feed"], "a2"), json={"day": 5}).status_code == 422
        assert c.post("/advisories/A1/amendments", headers=_hdr(tok["feed"], "a3"), json={"day": 5, "severity": 80, "extra": 1}).status_code == 422

        # Amend A1 on day 10: widen range to [1.0.0, 1.2.0) and bump severity to 90 (SLA 7d -> fix_by = opened_day + 7)
        r = c.post(
            "/advisories/A1/amendments",
            headers=_hdr(tok["feed"], "am1"),
            json={"day": 10, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 90},
        )
        assert r.status_code == 200
        assert r.json()["advisory"]["amended_day"] == 10
        assert r.json()["advisory"]["severity"] == 90

        # Check live exposures on day 10:
        # d1 opened on day 2 -> fix_by moved to 2 + 7 = 9 -> overdue=True!
        # d2 newly opened on day 10 -> fix_by = 10 + 7 = 17 -> overdue=False!
        exps = c.get("/exposures", headers=_hdr(tok["ops"])).json()["exposures"]
        assert len(exps) == 2
        by_dep = {e["deployment_id"]: e for e in exps}
        assert by_dep["d1"]["opened_day"] == 2 and by_dep["d1"]["fix_by"] == 9 and by_dep["d1"]["overdue"] is True
        assert by_dep["d2"]["opened_day"] == 10 and by_dep["d2"]["fix_by"] == 17 and by_dep["d2"]["overdue"] is False

        # Check as_of=5: only d1 exposed, severity was 40 (SLA 90d) -> fix_by = 2 + 90 = 92, overdue=False!
        exps_5 = c.get("/exposures?as_of=5", headers=_hdr(tok["ops"])).json()["exposures"]
        assert len(exps_5) == 1
        assert exps_5[0]["deployment_id"] == "d1"
        assert exps_5[0]["fix_by"] == 92 and exps_5[0]["overdue"] is False

        # Withdraw A1 on day 14
        assert c.post("/advisories/A1/withdrawal", headers=_hdr(tok["feed"], "wbad"), json={"day": 14, "extra": 1}).status_code == 422
        r = c.post("/advisories/A1/withdrawal", headers=_hdr(tok["feed"], "w1"), json={"day": 14})
        assert r.status_code == 200
        assert r.json()["advisory"]["withdrawn_day"] == 14
        assert r.json()["advisory"]["amended_day"] == 10

        # Live exposures now empty! as_of=13 still shows both!
        assert c.get("/exposures", headers=_hdr(tok["ops"])).json()["exposures"] == []
        assert len(c.get("/exposures?as_of=13", headers=_hdr(tok["ops"])).json()["exposures"]) == 2
        assert c.get("/exposures?as_of=14", headers=_hdr(tok["ops"])).json()["exposures"] == []

        # Amending, withdrawing, or flagging exploited a withdrawn advisory -> 409 withdrawn
        assert c.post("/advisories/A1/amendments", headers=_hdr(tok["feed"], "am2"), json={"day": 15, "severity": 50}).json()["error"]["code"] == "withdrawn"
        assert c.post("/advisories/A1/withdrawal", headers=_hdr(tok["feed"], "w2"), json={"day": 15}).json()["error"]["code"] == "withdrawn"
        assert c.post("/advisories/A1/exploited", headers=_hdr(tok["feed"], "ex1"), json={"day": 15}).json()["error"]["code"] == "withdrawn"


def test_late_exploits_late_scans_and_bitemporal_known(live_srv: RunningService):
    with httpx.Client(base_url=live_srv.url) as c:
        tok = _reset_basic(c)
        for i, ver in enumerate(("1.0.0", "1.2.0")):
            assert c.post("/releases", headers=_hdr(tok["feed"], f"r{i}"), json={"package": "libz", "version": ver, "day": 0}).status_code == 201
        assert c.post("/deployments/d1/scans", headers=_hdr(tok["scanner"], "s0"), json={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}).status_code == 200
        assert c.post(
            "/advisories",
            headers=_hdr(tok["feed"], "a1"),
            json={"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 70, "likelihood": 100, "day": 5},
        ).status_code == 201

        # Advance to day 20 via a release
        assert c.post("/releases", headers=_hdr(tok["feed"], "r20"), json={"package": "libz", "version": "1.3.0", "day": 20}).status_code == 201

        # Late exploit validation: since > day -> 422; since < published_day -> 409 before_publication
        assert c.post("/advisories/A1/exploited", headers=_hdr(tok["feed"], "e-bad1"), json={"day": 20, "since": 21}).status_code == 422
        assert c.post("/advisories/A1/exploited", headers=_hdr(tok["feed"], "e-bad2"), json={"day": 20, "since": -1}).status_code == 422
        r = c.post("/advisories/A1/exploited", headers=_hdr(tok["feed"], "e-bp"), json={"day": 20, "since": 4})
        assert r.status_code == 409 and r.json()["error"]["code"] == "before_publication"

        # Flag exploited on day 20 with since=10
        r = c.post("/advisories/A1/exploited", headers=_hdr(tok["feed"], "e-ok"), json={"day": 20, "since": 10})
        assert r.status_code == 200 and r.json()["advisory"]["exploited_day"] == 10
        # Raw-body idempotency: same key without since -> 409 idempotency_key_reuse
        assert c.post("/advisories/A1/exploited", headers=_hdr(tok["feed"], "e-ok"), json={"day": 20}).status_code == 409

        # Check bitemporal known on exploited:
        # as_of=12 (now): exploited=True; as_of=9 (now): exploited=False
        # as_of=12&known=15: exploited=False (flag wasn't known until day 20!)
        # as_of=12&known=20: exploited=True
        assert c.get("/exposures?as_of=12", headers=_hdr(tok["ops"])).json()["exposures"][0]["exploited"] is True
        assert c.get("/exposures?as_of=9", headers=_hdr(tok["ops"])).json()["exposures"][0]["exploited"] is False
        assert c.get("/exposures?as_of=12&known=15", headers=_hdr(tok["ops"])).json()["exposures"][0]["exploited"] is False
        assert c.get("/exposures?as_of=12&known=20", headers=_hdr(tok["ops"])).json()["exposures"][0]["exploited"] is True

        # Late scan boundary: highest=20, so day=5 (20-15) -> 409 stale_time; day=6 (20-14) -> 200!
        r = c.post("/deployments/d1/scans", headers=_hdr(tok["scanner"], "ls-old"), json={"day": 5, "packages": [{"package": "libz", "version": "1.2.0"}]})
        assert r.status_code == 409 and r.json()["error"]["code"] == "stale_time"

        # Send late scan on day 20 dated day 8 fixing libz to 1.2.0!
        r = c.post("/deployments/d1/scans", headers=_hdr(tok["scanner"], "ls-8"), json={"day": 8, "packages": [{"package": "libz", "version": "1.2.0"}]})
        assert r.status_code == 200
        assert r.json()["deployment"]["last_scan_day"] == 8
        assert r.json()["deployment"]["packages"][0]["version"] == "1.2.0"

        # Now live (day 20) has 0 exposures; as_of=7 has 1 exposure; as_of=8 has 0 exposures;
        # BUT as_of=10&known=15 (before day 20's late scan!) STILL shows 1 exposure (and exploited=False)!
        assert c.get("/exposures", headers=_hdr(tok["ops"])).json()["exposures"] == []
        assert len(c.get("/exposures?as_of=7", headers=_hdr(tok["ops"])).json()["exposures"]) == 1
        assert c.get("/exposures?as_of=8", headers=_hdr(tok["ops"])).json()["exposures"] == []
        e_10_15 = c.get("/exposures?as_of=10&known=15", headers=_hdr(tok["ops"])).json()["exposures"]
        assert len(e_10_15) == 1 and e_10_15[0]["exploited"] is False
        assert c.get("/exposures?as_of=10&known=20", headers=_hdr(tok["ops"])).json()["exposures"] == []

        # known validation errors: known without as_of, known < as_of, known > highest, known on /deployments/{id}
        assert c.get("/exposures?known=10", headers=_hdr(tok["ops"])).status_code == 422
        assert c.get("/exposures?as_of=12&known=11", headers=_hdr(tok["ops"])).status_code == 422
        assert c.get("/exposures?as_of=12&known=21", headers=_hdr(tok["ops"])).status_code == 422
        assert c.get("/summary?known=10", headers=_hdr(tok["ops"])).status_code == 422
        assert c.get("/deployments/d1?as_of=10&known=15", headers=_hdr(tok["ops"])).status_code == 422


def test_acceptances_summary_and_rule4_exclusion(live_srv: RunningService):
    with httpx.Client(base_url=live_srv.url) as c:
        tok = _reset_basic(c)
        for i, ver in enumerate(("1.0.0", "1.1.0")):
            assert c.post("/releases", headers=_hdr(tok["feed"], f"r{i}"), json={"package": "libz", "version": ver, "day": 0}).status_code == 201
        assert c.post("/deployments/d1/scans", headers=_hdr(tok["scanner"], "s1"), json={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}).status_code == 200
        assert c.post(
            "/advisories",
            headers=_hdr(tok["feed"], "a1"),
            json={"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 90, "likelihood": 100, "day": 0},
        ).status_code == 201
        assert c.post("/advisories/A1/exploited", headers=_hdr(tok["feed"], "ex"), json={"day": 8}).status_code == 200

        # Precedence & error checks on /acceptances
        assert c.post("/acceptances", headers=_hdr(tok["feed"], "ac0"), json={"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 8}).status_code == 403
        assert c.post("/acceptances", headers=_hdr(tok["t1"], "ac1"), json={"deployment_id": "d1", "advisory_id": "A1", "until": 7, "day": 8}).status_code == 422
        assert c.post("/acceptances", headers=_hdr(tok["t2"], "ac2"), json={"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 8}).status_code == 404
        assert c.post("/acceptances", headers=_hdr(tok["t1"], "ac3"), json={"deployment_id": "d1", "advisory_id": "NOPE", "until": 20, "day": 8}).json()["error"]["code"] == "not_exposed"

        # Before acceptance on day 8: opened 0, fix_by 7 -> overdue=True, exploited=True, risk=4*90*50=18000
        s_before = c.get("/summary", headers=_hdr(tok["ops"])).json()
        assert s_before == {"day": 8, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 18000}

        # Team t1 accepts d1/A1 until day 15
        r = c.post("/acceptances", headers=_hdr(tok["t1"], "ac-ok"), json={"deployment_id": "d1", "advisory_id": "A1", "until": 15, "day": 8})
        assert r.status_code == 201
        assert r.json() == {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 8, "until": 15}}

        # Overlapping extension until day 25
        r2 = c.post("/acceptances", headers=_hdr(tok["ops"], "ac-ext"), json={"deployment_id": "d1", "advisory_id": "A1", "until": 25, "day": 8})
        assert r2.status_code == 201

        # Exposure now shows accepted_until=25, overdue=False, exploited=True
        e = c.get("/exposures", headers=_hdr(tok["ops"])).json()["exposures"][0]
        assert e["accepted_until"] == 25 and e["overdue"] is False and e["exploited"] is True

        # Summary: open_exposures=1, overdue=0, exploited_open=1, risk=0!
        s_after = c.get("/summary", headers=_hdr(tok["ops"])).json()
        assert s_after == {"day": 8, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 0}

        # Plan on day 8 with 1 slot
        p = c.post("/plans", headers=_hdr(tok["ops"], "p8"), json={"day": 8, "slots": 1})
        assert p.status_code == 201


def test_crash_recovery_and_stage3_upgrade(tmp_path: Path):
    # 1. Start Stage 3 service in a separate namespace via importlib, run mutations, export v3!
    import importlib.util

    # Run Stage 3 export directly via subprocess to avoid module name collision with stage-4 `exposure`!
    import subprocess
    s3_script = f"""
import json, sys, tempfile, threading, httpx
from pathlib import Path
sys.path.insert(0, r"{STAGE3_DIR}")
from exposure.server import ExposureHTTPServer
from exposure.service import ExposureService
with tempfile.TemporaryDirectory() as td:
    svc = ExposureService(Path(td))
    srv = ExposureHTTPServer(("127.0.0.1", 0), svc)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with httpx.Client(base_url=f"http://127.0.0.1:{{srv.server_address[1]}}") as c:
            c.post("/_test/reset", json={{
                "teams": [{{"team_id": "t1", "token": "t1-tok"}}],
                "deployments": [{{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0,1,2,3,4,5,6]}}],
                "feed_token": "f-tok", "scanner_token": "s-tok", "ops_token": "o-tok"
            }})
            c.post("/releases", headers={{"Authorization": "Bearer f-tok", "Idempotency-Key": "r1"}}, json={{"package": "libz", "version": "1.0.0", "day": 0}})
            c.post("/releases", headers={{"Authorization": "Bearer f-tok", "Idempotency-Key": "r2"}}, json={{"package": "libz", "version": "1.1.0", "day": 0}})
            c.post("/deployments/d1/scans", headers={{"Authorization": "Bearer s-tok", "Idempotency-Key": "s1"}}, json={{"day": 2, "packages": [{{"package": "libz", "version": "1.0.0"}}]}})
            adv_r = c.post("/advisories", headers={{"Authorization": "Bearer f-tok", "Idempotency-Key": "a1"}}, json={{
                "advisory_id": "A1", "package": "libz",
                "ranges": [{{"introduced": "1.0.0", "fixed": "1.1.0"}}],
                "severity": 70, "likelihood": 100, "day": 5
            }})
            exp_doc = c.get("/_test/export").json()
            print(json.dumps({{"adv_resp": adv_r.json(), "export": exp_doc}}))
    finally:
        srv.shutdown(); srv.server_close(); svc.close()
"""
    proc = subprocess.run([sys.executable, "-c", s3_script], capture_output=True, text=True, check=True)
    s3_out = json.loads(proc.stdout)
    s3_export = s3_out["export"]
    s3_adv_resp = s3_out["adv_resp"]
    assert "amended_day" not in s3_adv_resp["advisory"]

    # 2. Import v3 into Stage 4 service
    data_dir = tmp_path / "s4_data"
    srv = RunningService(data_dir)
    try:
        with httpx.Client(base_url=srv.url) as c:
            assert c.post("/_test/import", json=s3_export).status_code == 204

            # Verbatim Stage 3 idempotency replay (NO amended_day/withdrawn_day injected!)
            replay = c.post(
                "/advisories",
                headers={"Authorization": "Bearer f-tok", "Idempotency-Key": "a1"},
                json={
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                    "severity": 70,
                    "likelihood": 100,
                    "day": 5,
                },
            )
            assert replay.status_code == 201 and replay.json() == s3_adv_resp

            # GET /advisories/A1 returns Stage 4 schema with amended_day=None, withdrawn_day=None
            g = c.get("/advisories/A1", headers={"Authorization": "Bearer o-tok"}).json()["advisory"]
            assert g["amended_day"] is None and g["withdrawn_day"] is None

            # Imported highest_day = 5: scan dated 4 -> 409 stale_time; known=4 -> 422!
            assert c.post("/deployments/d1/scans", headers={"Authorization": "Bearer s-tok", "Idempotency-Key": "s-pre"}, json={"day": 4, "packages": []}).json()["error"]["code"] == "stale_time"
            assert c.get("/exposures?as_of=4&known=4", headers={"Authorization": "Bearer o-tok"}).status_code == 422
            assert c.get("/exposures?as_of=5&known=5", headers={"Authorization": "Bearer o-tok"}).status_code == 200

            # Advance to day 8 via amendment, then send late scan dated day 5 (allowed since >= min_scan_day=5!)
            assert c.post("/advisories/A1/amendments", headers={"Authorization": "Bearer f-tok", "Idempotency-Key": "am8"}, json={"day": 8, "severity": 95}).status_code == 200
            assert c.post("/deployments/d1/scans", headers={"Authorization": "Bearer s-tok", "Idempotency-Key": "ls5"}, json={"day": 5, "packages": [{"package": "libz", "version": "1.1.0"}]}).status_code == 200

            # Live (day 8): closed by late scan on day 5!
            assert c.get("/exposures", headers={"Authorization": "Bearer o-tok"}).json()["exposures"] == []
            # Known on day 5 (before day 8's late scan): still open!
            e_5_5 = c.get("/exposures?as_of=5&known=5", headers={"Authorization": "Bearer o-tok"}).json()["exposures"]
            assert len(e_5_5) == 1 and e_5_5[0]["fix_by"] == 35  # severity was 70 on day 5 -> 5 + 30

            # Export v4
            v4_export = c.get("/_test/export").json()
    finally:
        srv.stop()

    # 3. Crash-recovery restart from WAL/snapshot!
    srv2 = RunningService(data_dir)
    try:
        with httpx.Client(base_url=srv2.url) as c:
            assert c.get("/exposures", headers={"Authorization": "Bearer o-tok"}).json()["exposures"] == []
            e_5_5 = c.get("/exposures?as_of=5&known=5", headers={"Authorization": "Bearer o-tok"}).json()["exposures"]
            assert len(e_5_5) == 1 and e_5_5[0]["fix_by"] == 35
            # Re-import v4 export into fresh state
            assert c.post("/_test/import", json=v4_export).status_code == 204
            assert c.get("/exposures?as_of=5&known=5", headers={"Authorization": "Bearer o-tok"}).json()["exposures"] == e_5_5
    finally:
        srv2.stop()


def test_world_4_multi_profile_and_largest_benchmark():
    """Run world_4.py across all 4 profiles + largest(), auditing every rule and measuring score vs starting policy."""
    import world_1
    import world_4

    class InProcessClient:
        def __init__(self, svc: ExposureService):
            self.svc = svc
            self.calls = 0
            self.slowest_ms = 0.0

        @property
        def slowest(self) -> float:
            return self.slowest_ms / 1000.0

        def _req(self, method: str, path: str, token: str | None, body: dict | None = None,
                 key: str | None = None, params: dict | None = None) -> tuple[int, dict | None]:
            self.calls += 1
            t0 = time.perf_counter()
            auth_h = [f"Bearer {token}"] if token is not None else []
            idem_h = [key] if key is not None else []
            raw = json.dumps(body).encode("utf-8") if body is not None else b""
            q_items = [(k, str(v)) for k, v in (params or {}).items()]

            if path == "/_test/reset":
                status, resp = self.svc.handle_reset(raw)
            elif path == "/tokens":
                status, resp = self.svc.handle_post_tokens(auth_h, idem_h, raw)
            elif path == "/releases":
                status, resp = self.svc.handle_post_releases(auth_h, idem_h, raw)
            elif path == "/yanks":
                status, resp = self.svc.handle_post_yanks(auth_h, idem_h, raw)
            elif path == "/freezes":
                status, resp = self.svc.handle_post_freezes(auth_h, idem_h, raw)
            elif path == "/acceptances":
                status, resp = self.svc.handle_post_acceptances(auth_h, idem_h, raw)
            elif path == "/advisories":
                status, resp = self.svc.handle_post_advisories(auth_h, idem_h, raw)
            elif path == "/plans":
                status, resp = self.svc.handle_post_plans(auth_h, idem_h, raw)
            elif path == "/exposures":
                status, resp = self.svc.handle_get_exposures(auth_h, q_items)
            elif path == "/summary":
                status, resp = self.svc.handle_get_summary(auth_h, q_items)
            elif path.startswith("/advisories/") and path.endswith("/exploited"):
                aid = path.split("/")[2]
                status, resp = self.svc.handle_post_advisory_exploited(aid, auth_h, idem_h, raw)
            elif path.startswith("/advisories/") and path.endswith("/amendments"):
                aid = path.split("/")[2]
                status, resp = self.svc.handle_post_advisory_amendment(aid, auth_h, idem_h, raw)
            elif path.startswith("/advisories/") and path.endswith("/withdrawal"):
                aid = path.split("/")[2]
                status, resp = self.svc.handle_post_advisory_withdrawal(aid, auth_h, idem_h, raw)
            elif path.startswith("/advisories/"):
                aid = path.split("/")[2]
                status, resp = self.svc.handle_get_advisory(aid, auth_h)
            elif path.startswith("/deployments/") and path.endswith("/scans"):
                did = path.split("/")[2]
                status, resp = self.svc.handle_post_scan(did, auth_h, idem_h, raw)
            elif path.startswith("/deployments/") and path.endswith("/changes"):
                did = path.split("/")[2]
                status, resp = self.svc.handle_post_change(did, auth_h, idem_h, raw)
            elif path.startswith("/deployments/"):
                did = path.split("/")[2]
                status, resp = self.svc.handle_get_deployment(did, auth_h, q_items)
            else:
                raise AssertionError(f"Unhandled path: {method} {path}")

            dt = (time.perf_counter() - t0) * 1000.0
            if dt > self.slowest_ms:
                self.slowest_ms = dt
            return status, resp

        def reset(self, body: dict) -> None:
            status, resp = self._req("POST", "/_test/reset", None, body=body)
            assert status == 204, f"reset failed: {status} {resp}"

        def post(self, path: str, token: str | None, body: dict, key: str | None = None):
            return self._req("POST", path, token, body=body, key=key)

        def get(self, path: str, token: str, **params):
            status, resp = self._req("GET", path, token, params=params)
            if status != 200:
                raise AssertionError(f"GET {path} failed with {status}: {resp}")
            return resp

        def stats(self):
            return self.calls, self.slowest_ms / 1000.0

    # Stage 4 starting-policy reference planner for score comparison.
    def run_baseline(quarter: dict) -> int:
        from exposure.planner import _accepted_until_on, _find_broken, _is_frozen, _marginal_slot_cost, _in_range
        from exposure.versions import fix_by_day as fbd, parse_version_order as pvo, version_in_compiled_ranges as vicr

        with tempfile.TemporaryDirectory() as td:
            svc = ExposureService(Path(td))
            svc.store.sync = lambda _lsn: None  # speed up baseline reference only

            def baseline_plan(day, slots):
                if slots <= 0:
                    return []
                dow = day % 7
                elig = {}
                for did, dep in svc.deployments.items():
                    if not dep["packages"] or dow not in dep["windows_set"]:
                        continue
                    if _is_frozen(svc.freezes_by_dep.get(did, ()), day):
                        continue
                    elig[did] = (dep, {pk: pvo(pk[0], vs) for pk, vs in dep["packages"].items()})
                exps = []
                for did, (dep, _) in elig.items():
                    for aid, exp in svc.exposures_by_dep[did].items():
                        if _accepted_until_on(svc.acceptances_by_pair, did, aid, day) is not None:
                            continue
                        adv = svc.advisories[aid]
                        due = fbd(exp["opened_day"], adv["severity"])
                        exps.append((did, aid, (exp["ecosystem"], exp["package"]), adv["exploited_day"] is not None, due))
                exps.sort(key=lambda x: (not x[3], x[4], x[0], x[1]))

                upgrades = []
                plan_vk = {did: {} for did in elig}
                chosen_cohorts = set()
                used = 0

                def solve_min(did, rv, pv, pk, targets, rem):
                    # Exact minimal-upgrade closing set matching Stage 4 starting policy (with dep_fixed pruning)
                    for max_len in range(1, min(rem + 1, 6)):
                        for vk, vs in targets:
                            seen = set()
                            def dfs(ch, ch_vk):
                                if len(ch) > max_len:
                                    return None
                                sk = frozenset(ch_vk.items())
                                if sk in seen:
                                    return None
                                seen.add(sk)
                                if _marginal_slot_cost(ch, chosen_cohorts) > rem:
                                    return None
                                prob = _find_broken(rv, pv, ch_vk, svc.releases)
                                if prob is None:
                                    return ch
                                if len(ch) == max_len:
                                    return None
                                holder, dpk, intro, fixed = prob
                                opts = []
                                if dpk in rv and dpk not in ch and dpk not in pv:
                                    for dvk, dvs in svc.sorted_releases_by_pkg.get(dpk, ()):
                                        rel = svc.releases.get((dpk[0], dpk[1], dvk))
                                        if rel and rel["yanked_day"] is None and dvk > rv[dpk] and _in_range(dvk, intro, fixed):
                                            opts.append((dpk, dvk, dvs))
                                dep_fixed = (dpk not in rv) or (dpk in ch) or (dpk in pv)
                                if holder not in ch and holder not in pv:
                                    dep_after = ch_vk.get(dpk, pv.get(dpk, rv.get(dpk)))
                                    for hvk, hvs in svc.sorted_releases_by_pkg.get(holder, ()):
                                        rel = svc.releases.get((holder[0], holder[1], hvk))
                                        if rel and rel["yanked_day"] is None and hvk > rv[holder]:
                                            if dep_fixed:
                                                ok = True
                                                for req_dep, (ri, rf) in rel["compiled_requires"]:
                                                    if req_dep == dpk:
                                                        ok = dep_after is not None and _in_range(dep_after, ri, rf)
                                                        break
                                                if not ok:
                                                    continue
                                            opts.append((holder, hvk, hvs))
                                for opk, ovk, ovs in opts:
                                    nc = dict(ch); nc[opk] = (ovk, ovs)
                                    nvk = dict(ch_vk); nvk[opk] = ovk
                                    r = dfs(nc, nvk)
                                    if r is not None:
                                        return r
                                return None
                            found = dfs({pk: (vk, vs)}, {pk: vk})
                            if found is not None:
                                return found
                    return None

                while used < slots:
                    added_single = False
                    for did, aid, pk, _, _ in exps:
                        if used >= slots:
                            break
                        pv = plan_vk[did]
                        if pk in pv:
                            continue
                        _, rv = elig[did]
                        adv = svc.advisories[aid]
                        for vk, vs in svc.sorted_releases_by_pkg.get(pk, ()):
                            rel = svc.releases.get((pk[0], pk[1], vk))
                            if rel is None or rel["yanked_day"] is not None or vk <= rv[pk]:
                                continue
                            if vicr(vk, adv["compiled_ranges"]):
                                continue
                            mc = _marginal_slot_cost({pk: (vk, vs)}, chosen_cohorts)
                            if used + mc <= slots and _find_broken(rv, pv, {pk: vk}, svc.releases) is None:
                                pv[pk] = vk
                                if pk[0] != "plain":
                                    chosen_cohorts.add((pk[0], pk[1], vk))
                                upgrades.append({"deployment_id": did, "ecosystem": pk[0], "package": pk[1], "version": vs})
                                used += mc
                                added_single = True
                                break
                    if added_single:
                        continue
                    added_set = False
                    for did, aid, pk, _, _ in exps:
                        if used >= slots:
                            break
                        pv = plan_vk[did]
                        if pk in pv:
                            continue
                        _, rv = elig[did]
                        adv = svc.advisories[aid]
                        targets = [
                            (vk, vs)
                            for vk, vs in svc.sorted_releases_by_pkg.get(pk, ())
                            if (rel := svc.releases.get((pk[0], pk[1], vk))) is not None
                            and rel["yanked_day"] is None
                            and vk > rv[pk]
                            and not vicr(vk, adv["compiled_ranges"])
                        ]
                        found = solve_min(did, rv, pv, pk, targets, slots - used)
                        if found is not None:
                            mc = _marginal_slot_cost(found, chosen_cohorts)
                            for bpk, (bvk, bvs) in found.items():
                                pv[bpk] = bvk
                                if bpk[0] != "plain":
                                    chosen_cohorts.add((bpk[0], bpk[1], bvk))
                                upgrades.append({"deployment_id": did, "ecosystem": bpk[0], "package": bpk[1], "version": bvs})
                            used += mc
                            added_set = True
                            break
                    if not added_set:
                        break
                return upgrades

            # Patch handle_post_plans on baseline instance only
            orig_handle = svc.handle_post_plans
            def patched_plans(auth_h, idem_h, raw):
                import exposure.service as s_mod
                old_cp = s_mod.compute_plan
                s_mod.compute_plan = lambda **kw: baseline_plan(kw["day"], kw["slots"])
                try:
                    return orig_handle(auth_h, idem_h, raw)
                finally:
                    s_mod.compute_plan = old_cp
            svc.handle_post_plans = patched_plans
            try:
                client = InProcessClient(svc)
                w = world_4.World(quarter, client)
                res = w.play()
                return res.loss
            finally:
                svc.close()

    cases = [
        ("standard-101", world_4.make_quarter(101, profile="standard")),
        ("shared-101", world_4.make_quarter(101, profile="shared")),
        ("staggered-101", world_4.make_quarter(101, profile="staggered")),
        ("interrupted-101", world_4.make_quarter(101, profile="interrupted")),
        ("interrupted-202", world_4.make_quarter(202, profile="interrupted")),
        ("largest-interrupted-909", world_4.make_quarter(909, profile="interrupted", **world_4.largest())),
    ]

    scores = []
    for label, quarter in cases:
        base_loss = run_baseline(quarter)
        with tempfile.TemporaryDirectory() as td:
            svc = ExposureService(Path(td))
            try:
                svc.store.sync = lambda _lsn: None  # in-process benchmark (real fsync tested in crash test & Docker harness)
                client = InProcessClient(svc)
                w = world_4.World(quarter, client)
                res = w.play()
                world_4.audit(w)
            finally:
                svc.close()
        score = 100.0 * (1.0 - res.loss / base_loss)
        scores.append(score)
        print(
            f"[BENCH {label}] base={base_loss:,} ours={res.loss:,} score={score:.1f} "
            f"calls={client.calls:,} slowest={client.slowest*1000:.1f}ms",
            flush=True,
        )
        assert score > 30.0, f"{label} score too low: {score:.1f}"
        assert client.slowest < 0.8, f"{label} slowest call too slow: {client.slowest*1000:.1f}ms"

    print(f"[BENCH MEAN] {sum(scores)/len(scores):.2f}", flush=True)
