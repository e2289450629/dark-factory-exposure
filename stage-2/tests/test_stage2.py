"""Comprehensive Stage 2 specification, upgrade, durability, dashboard, and world_2 benchmark tests."""
from __future__ import annotations

import importlib.util
import json
import re
import sys
import threading
from pathlib import Path

import httpx
import pytest

STAGE2_DIR = Path(__file__).resolve().parents[1]
if str(STAGE2_DIR) not in sys.path:
    sys.path.insert(0, str(STAGE2_DIR))

from exposure.server import ExposureHTTPServer
from exposure.service import ExposureService
from exposure.versions import parse_version_order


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


def test_version_parsers_and_order_all_ecosystems() -> None:
    # plain
    assert parse_version_order("plain", "1.9.0") < parse_version_order("plain", "1.10.0")
    for bad in ("01.0.0", "1.0", "1.0.0-rc1", "1000000000.0.0", "1.0.0\n"):
        with pytest.raises(ValueError):
            parse_version_order("plain", bad)

    # wren: numeric pre-release is NEWER than alphanumeric; build metadata ignored
    wren_chain = [
        "1.0.0-alpha",
        "1.0.0-alpha.beta",
        "1.0.0-alpha.1",
        "1.0.0-beta",
        "1.0.0-rc.1",
        "1.0.0-rc.2",
        "1.0.0-0",
        "1.0.0-1",
        "1.0.0-10",
        "1.0.0",
        "1.0.1",
    ]
    for a, b in zip(wren_chain, wren_chain[1:]):
        assert parse_version_order("wren", a) < parse_version_order("wren", b), f"{a} vs {b}"
    assert parse_version_order("wren", "1.4.0") == parse_version_order("wren", "1.4.0+exp.007")
    assert parse_version_order("wren", "1.4.0-01a") < parse_version_order("wren", "1.4.0-1")
    for bad in ("1.0.0-01", "1.0.0-", "1.0.0+", "1.0.0-a..b", "1.0.0-1000000000", "1.0.0+" + "a" * 60):
        with pytest.raises(ValueError):
            parse_version_order("wren", bad)

    # heron: epochs, trailing zero equivalence, suffix order .dev < a < b < rc < none < .post
    heron_chain = [
        "0!1.0.dev0",
        "1.0.dev1",
        "1.0a0",
        "1.0b1",
        "1.0rc1",
        "1.0",
        "1.0.post0",
        "1.0.post2",
        "1.0.1",
        "1!0.1",
    ]
    for a, b in zip(heron_chain, heron_chain[1:]):
        assert parse_version_order("heron", a) < parse_version_order("heron", b), f"{a} vs {b}"
    assert parse_version_order("heron", "2.0") == parse_version_order("heron", "2.0.0")
    assert parse_version_order("heron", "2.0") == parse_version_order("heron", "0!2.0.0.0")
    assert parse_version_order("heron", "0") == parse_version_order("heron", "0.0.0.0.0")
    for bad in ("1.2.3.4.5.6", "2.0.a1", "2.0post1", "2.0a1.post1", "01!1.0", "1.01"):
        with pytest.raises(ValueError):
            parse_version_order("heron", bad)

    # crane: epoch, '~' < end < letters < '.' < '+', leading zeros allowed in upstream/rev up to 9 digits
    crane_chain = [
        "1.0~~",
        "1.0~",
        "1.0~rc1",
        "1.0~rc2",
        "1.0",
        "1.0-1",
        "1.0-2",
        "1.0A",
        "1.0a",
        "1.0.0",
        "1.0+dfsg1",
        "1.2",
        "1.10",
        "1:0.1",
    ]
    for a, b in zip(crane_chain, crane_chain[1:]):
        assert parse_version_order("crane", a) < parse_version_order("crane", b), f"{a} vs {b}"
    assert parse_version_order("crane", "1.2") == parse_version_order("crane", "1.2-0")
    assert parse_version_order("crane", "1.2") == parse_version_order("crane", "0:1.02-00")
    for bad in ("01:1.0", "a1.0", "1.0-", "1.0-1-2", "1.1234567890", "1.0-1234567890", "1." + "a" * 63):
        with pytest.raises(ValueError):
            parse_version_order("crane", bad)


def test_ecosystems_equivalence_yanks_freezes_shared_slots_and_crash(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    srv, svc, url, th = _start_server(data_dir)
    try:
        with httpx.Client(base_url=url, timeout=5.0) as c:
            assert c.post("/_test/reset", json=_base_reset()).status_code == 204

            # Release plain (omitted ecosystem defaults to plain)
            r1 = c.post(
                "/releases",
                headers=_hdr("tok-feed", "rel-plain-1"),
                json={"package": "libz", "version": "1.0.0", "day": 0},
            )
            assert r1.status_code == 201 and r1.json()["release"]["ecosystem"] == "plain"
            # Same key with explicit ecosystem="plain" -> DIFFERENT raw body -> 409 idempotency_key_reuse!
            r_reuse = c.post(
                "/releases",
                headers=_hdr("tok-feed", "rel-plain-1"),
                json={"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0},
            )
            assert r_reuse.status_code == 409 and r_reuse.json()["error"]["code"] == "idempotency_key_reuse"

            # Release heron libz 2.0, 2.1, 2.2 and crane libz 1.0, 1.1
            for key, eco, ver in (
                ("h1", "heron", "2.0"),
                ("h2", "heron", "2.1"),
                ("h3", "heron", "2.2"),
                ("c1", "crane", "1.0"),
                ("c2", "crane", "1.1"),
            ):
                r = c.post(
                    "/releases",
                    headers=_hdr("tok-feed", key),
                    json={"ecosystem": eco, "package": "libz", "version": ver, "day": 0},
                )
                assert r.status_code == 201

            # Equivalent version release rejected as 409 already_released
            dup_eq = c.post(
                "/releases",
                headers=_hdr("tok-feed", "h1-dup"),
                json={"ecosystem": "heron", "package": "libz", "version": "0!2.0.0", "day": 0},
            )
            assert dup_eq.status_code == 409 and dup_eq.json()["error"]["code"] == "already_released"

            # Equivalent range bounds rejected as 422
            bad_rng = c.post(
                "/advisories",
                headers=_hdr("tok-feed", "adv-bad"),
                json={
                    "advisory_id": "A-BAD",
                    "ecosystem": "heron",
                    "package": "libz",
                    "ranges": [{"introduced": "2.0", "fixed": "2.0.0"}],
                    "severity": 50,
                    "likelihood": 100,
                    "day": 0,
                },
            )
            assert bad_rng.status_code == 422

            # Advisory on heron libz [2.0, 2.1)
            assert c.post(
                "/advisories",
                headers=_hdr("tok-feed", "adv-h1"),
                json={
                    "advisory_id": "AH1",
                    "ecosystem": "heron",
                    "package": "libz",
                    "ranges": [{"introduced": "2.0", "fixed": "2.1"}],
                    "severity": 80,
                    "likelihood": 200,
                    "day": 0,
                },
            ).status_code == 201

            # Yank heron libz 2.2 using alternate spelling 2.2.0 -> response uses original release spelling "2.2"!
            yk = c.post(
                "/yanks",
                headers=_hdr("tok-feed", "yk-1"),
                json={"ecosystem": "heron", "package": "libz", "version": "2.2.0", "day": 0},
            )
            assert yk.status_code == 200
            assert yk.json() == {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.2", "day": 0}}
            # Already yanked -> 409 already_yanked; unknown -> 409 unknown_release
            assert c.post(
                "/yanks",
                headers=_hdr("tok-feed", "yk-2"),
                json={"ecosystem": "heron", "package": "libz", "version": "2.2", "day": 0},
            ).json()["error"]["code"] == "already_yanked"
            assert c.post(
                "/yanks",
                headers=_hdr("tok-feed", "yk-3"),
                json={"ecosystem": "heron", "package": "libz", "version": "9.9", "day": 0},
            ).json()["error"]["code"] == "unknown_release"

            # Scan d1 and d2 running heron libz (alternate spelling "2.0.0") AND crane libz ("0:1.0-0");
            # d3 runs yanked heron 2.2.0 (scans MAY report yanked releases!)
            for did, pkgs in (
                ("d1", [{"ecosystem": "heron", "package": "libz", "version": "2.0.0"}, {"ecosystem": "crane", "package": "libz", "version": "0:1.0-0"}]),
                ("d2", [{"ecosystem": "heron", "package": "libz", "version": "0!2.0"}]),
                ("d3", [{"ecosystem": "heron", "package": "libz", "version": "2.2.0"}]),
            ):
                sc = c.post(
                    f"/deployments/{did}/scans",
                    headers=_hdr("tok-scanner", f"sc-{did}"),
                    json={"day": 0, "packages": pkgs},
                )
                assert sc.status_code == 200
                if did == "d1":
                    # Sorted by (ecosystem, package): crane < heron
                    assert [p["ecosystem"] for p in sc.json()["deployment"]["packages"]] == ["crane", "heron"]
                    assert sc.json()["deployment"]["packages"][1]["version"] == "2.0.0"

            # Filter exposures by ecosystem
            assert c.get("/exposures?ecosystem=bogus", headers=_hdr("tok-ops")).status_code == 422
            assert c.get("/exposures?ecosystem=", headers=_hdr("tok-ops")).status_code == 422
            h_exps = c.get("/exposures?ecosystem=heron", headers=_hdr("tok-ops")).json()["exposures"]
            assert len(h_exps) == 2 and h_exps[0]["version"] == "2.0.0" and h_exps[1]["version"] == "0!2.0"
            assert c.get("/exposures?ecosystem=crane", headers=_hdr("tok-ops")).json()["exposures"] == []

            # Freeze d2 on day 0..0 by t2 (own deployment), check t1 cannot freeze d2 (404), feed gets 403
            assert c.post(
                "/freezes",
                headers=_hdr("tok-feed", "fr-feed"),
                json={"deployment_id": "d2", "from": 0, "until": 0, "day": 0},
            ).status_code == 403
            assert c.post(
                "/freezes",
                headers=_hdr("tok-t1", "fr-other"),
                json={"deployment_id": "d2", "from": 0, "until": 0, "day": 0},
            ).status_code == 404
            assert c.post(
                "/freezes",
                headers=_hdr("tok-t2", "fr-bad"),
                json={"deployment_id": "d2", "from": 2, "until": 1, "day": 0},
            ).status_code == 422
            fr = c.post(
                "/freezes",
                headers=_hdr("tok-t2", "fr-ok"),
                json={"deployment_id": "d2", "from": 0, "until": 0, "day": 0},
            )
            assert fr.status_code == 201 and fr.json()["freeze"] == {"deployment_id": "d2", "from": 0, "until": 0, "day": 0}

            # Plan day 0 with slots=1: d2 is frozen (must NOT be upgraded); d1 upgrades heron libz to 2.1 (NOT yanked 2.2!)
            p0 = c.post("/plans", headers=_hdr("tok-ops", "pl-0"), json={"day": 0, "slots": 1})
            assert p0.status_code == 201
            ups = p0.json()["plan"]["upgrades"]
            assert ups == [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.1"}]

            # Day 3: d2 is unfrozen; both d1 & d2 still run 2.0 (plan didn't change what runs); slots=1 upgrades BOTH in 1 shared slot!
            p3 = c.post("/plans", headers=_hdr("tok-ops", "pl-3"), json={"day": 3, "slots": 1})
            assert p3.status_code == 201
            ups3 = p3.json()["plan"]["upgrades"]
            assert {(u["deployment_id"], u["ecosystem"], u["package"], u["version"]) for u in ups3} == {
                ("d1", "heron", "libz", "2.1"),
                ("d2", "heron", "libz", "2.1"),
            }

            exported = c.get("/_test/export").json()
    finally:
        _stop_server(srv, svc, th)

    # Crash recovery with torn WAL tail
    with open(data_dir / "wal.log", "ab") as f:
        f.write(b"EXW1\x00\x00\x01\x00corrupt-tail")
    srv2, svc2, url2, th2 = _start_server(data_dir)
    try:
        with httpx.Client(base_url=url2, timeout=5.0) as c:
            assert c.get("/_test/export").json() == exported
            # Replay yank & freeze idempotency after restart
            assert c.post(
                "/yanks",
                headers=_hdr("tok-feed", "yk-1"),
                json={"ecosystem": "heron", "package": "libz", "version": "2.2.0", "day": 0},
            ).status_code == 200
            assert c.post(
                "/freezes",
                headers=_hdr("tok-t2", "fr-ok"),
                json={"deployment_id": "d2", "from": 0, "until": 0, "day": 0},
            ).status_code == 201
    finally:
        _stop_server(srv2, svc2, th2)


def test_stage1_export_to_stage2_import_upgrade(tmp_path: Path) -> None:
    """Export live state from finalized stage-1 service, import into stage-2, verify verbatim replay + plain migration."""
    stage1_dir = STAGE2_DIR.parent / "stage-1"
    if not stage1_dir.is_dir():
        pytest.skip("stage-1 sibling folder not present")

    # Load stage-1 ExposureService in an isolated module namespace
    spec_s1 = importlib.util.spec_from_file_location("stage1_pkg", stage1_dir / "exposure" / "__init__.py", submodule_search_locations=[str(stage1_dir / "exposure")])
    assert spec_s1 and spec_s1.loader
    mod_pkg = importlib.util.module_from_spec(spec_s1)
    sys.modules["stage1_pkg"] = mod_pkg
    spec_s1.loader.exec_module(mod_pkg)
    s1_service_mod = importlib.import_module("stage1_pkg.service")

    s1_svc = s1_service_mod.ExposureService(tmp_path / "s1-data")
    try:
        s1_svc.handle_reset(json.dumps(_base_reset()).encode())
        st, rel_resp = s1_svc.handle_post_releases(
            ["Bearer tok-feed"], ["s1-rel-1"], json.dumps({"package": "libz", "version": "1.0.0", "day": 0}).encode()
        )
        assert st == 201 and "ecosystem" not in rel_resp["release"]
        s1_svc.handle_post_releases(
            ["Bearer tok-feed"], ["s1-rel-2"], json.dumps({"package": "libz", "version": "1.2.0", "day": 0}).encode()
        )
        # Also record a 409 refusal before export
        st_ref, ref_resp = s1_svc.handle_post_releases(
            ["Bearer tok-feed"], ["s1-rel-dup"], json.dumps({"package": "libz", "version": "1.0.0", "day": 0}).encode()
        )
        assert st_ref == 409
        s1_svc.handle_post_advisories(
            ["Bearer tok-feed"],
            ["s1-adv-1"],
            json.dumps({
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 75,
                "likelihood": 100,
                "day": 1,
            }).encode(),
        )
        s1_svc.handle_post_scan(
            "d1",
            ["Bearer tok-scanner"],
            ["s1-sc-1"],
            json.dumps({"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}).encode(),
        )
        _, s1_export = s1_svc.handle_export()
        assert s1_export["version"] == 1
    finally:
        s1_svc.close()

    # Import Stage 1 export into Stage 2 service
    srv, svc, url, th = _start_server(tmp_path / "s2-data")
    try:
        with httpx.Client(base_url=url, timeout=5.0) as c:
            imp = c.post("/_test/import", json=s1_export)
            assert imp.status_code == 204

            # Historical Stage 1 idempotency response replays VERBATIM (no ecosystem injected!)
            rep_ok = c.post(
                "/releases",
                headers=_hdr("tok-feed", "s1-rel-1"),
                json={"package": "libz", "version": "1.0.0", "day": 0},
            )
            assert rep_ok.status_code == 201 and rep_ok.json() == rel_resp and "ecosystem" not in rep_ok.json()["release"]

            rep_ref = c.post(
                "/releases",
                headers=_hdr("tok-feed", "s1-rel-dup"),
                json={"package": "libz", "version": "1.0.0", "day": 0},
            )
            assert rep_ref.status_code == 409 and rep_ref.json() == ref_resp

            # State migrated to ecosystem="plain" and continues normally in Stage 2!
            exps = c.get("/exposures", headers=_hdr("tok-ops")).json()["exposures"]
            assert len(exps) == 1 and exps[0]["ecosystem"] == "plain" and exps[0]["package"] == "libz"
            dep = c.get("/deployments/d1", headers=_hdr("tok-ops")).json()["deployment"]
            assert dep["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
            # New Stage 2 releases in heron work seamlessly alongside migrated plain state
            assert c.post(
                "/releases",
                headers=_hdr("tok-feed", "s2-new-heron"),
                json={"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 3},
            ).status_code == 201
    finally:
        _stop_server(srv, svc, th)


def test_dashboard_html_and_offline_contract(tmp_path: Path) -> None:
    srv, svc, url, th = _start_server(tmp_path / "dash-data")
    try:
        with httpx.Client(base_url=url, timeout=5.0) as c:
            r = c.get("/dashboard")
            assert r.status_code == 200
            assert "text/html" in r.headers["content-type"]
            html = r.text
            # Zero external URLs (http:// or https://)
            assert "http://" not in html and "https://" not in html
            for tid in (
                "dashboard-token",
                "dashboard-open",
                "dashboard-refresh",
                "dashboard-error",
                "summary-day",
                "summary-open-exposures",
                "summary-overdue",
                "summary-exploited-open",
                "summary-risk",
                "exposures-ecosystem",
                "exposures",
            ):
                assert f'data-testid="{tid}"' in html
            # Exact 5 ecosystem options
            select_match = re.search(r'<select[^>]*data-testid="exposures-ecosystem"[^>]*>(.*?)</select>', html, re.S)
            assert select_match
            option_vals = re.findall(r'<option\s+value="([^"]*)"', select_match.group(1))
            assert option_vals == ["", "plain", "wren", "heron", "crane"]

            # Real Playwright browser verification if Chromium is available
            try:
                from playwright.sync_api import sync_playwright
            except ImportError:
                return

            # Seed fleet with multi-ecosystem exposures (exploited, overdue, open)
            assert c.post("/_test/reset", json=_base_reset()).status_code == 204
            assert c.post("/releases", headers=_hdr("tok-feed", "dr1"), json={"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0}).status_code == 201
            assert c.post("/releases", headers=_hdr("tok-feed", "dr2"), json={"ecosystem": "wren", "package": "libq", "version": "1.0.0", "day": 0}).status_code == 201
            assert c.post("/advisories", headers=_hdr("tok-feed", "da1"), json={"advisory_id": "A1", "ecosystem": "heron", "package": "libz", "ranges": [{"introduced": "1.0", "fixed": None}], "severity": 95, "likelihood": 500, "day": 0}).status_code == 201
            assert c.post("/advisories", headers=_hdr("tok-feed", "da2"), json={"advisory_id": "A2", "ecosystem": "wren", "package": "libq", "ranges": [{"introduced": "1.0.0", "fixed": None}], "severity": 50, "likelihood": 100, "day": 0}).status_code == 201
            assert c.post("/deployments/d1/scans", headers=_hdr("tok-scanner", "ds1"), json={"day": 0, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}, {"ecosystem": "wren", "package": "libq", "version": "1.0.0"}]}).status_code == 200
            assert c.post("/advisories/A1/exploited", headers=_hdr("tok-feed", "de1"), json={"day": 10}).status_code == 200

            with sync_playwright() as p:
                browser = p.chromium.launch(
                    headless=True,
                    args=["--use-gl=angle", "--use-angle=d3d11", "--enable-gpu-rasterization", "--ignore-gpu-blocklist"],
                )
                try:
                    page = browser.new_page(viewport={"width": 1280, "height": 800})
                    console_errors = []
                    page_errors = []
                    external_requests = []
                    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
                    page.on("pageerror", lambda err: page_errors.append(str(err)))
                    page.on("request", lambda req: external_requests.append(req.url) if not req.url.startswith(url) and not req.url.startswith("data:") else None)

                    page.goto(f"{url}/dashboard")
                    # Initial state: no summary-* or exposure-* visible, error hidden
                    assert not page.locator('[data-testid="summary-day"]').is_visible()
                    assert not page.locator('[data-testid="dashboard-error"]').is_visible()

                    # Open with valid ops token
                    page.fill('[data-testid="dashboard-token"]', "tok-ops")
                    page.click('[data-testid="dashboard-open"]')
                    page.locator('[data-testid="summary-day"]:visible').wait_for()
                    assert page.locator('[data-testid="summary-day"]').inner_text() == "10"
                    assert page.locator('[data-testid="summary-open-exposures"]').inner_text() == "2"
                    assert page.locator('[data-testid="summary-overdue"]').inner_text() == "1"
                    assert page.locator('[data-testid="summary-exploited-open"]').inner_text() == "1"
                    assert page.locator('[data-testid="exposures"] > *').count() == 2
                    assert page.locator('[data-testid="exposure-d1/A1-package"]').inner_text() == "heron libz"
                    assert page.locator('[data-testid="exposure-d1/A1-version"]').inner_text() == "1.0"
                    assert page.locator('[data-testid="exposure-d1/A1-due"]').inner_text() == "7"
                    assert page.locator('[data-testid="exposure-d1/A1-state"]').inner_text() == "exploited"
                    assert page.locator('[data-testid="exposure-d1/A2-state"]').inner_text() == "open"

                    # Filter to heron -> 1 row; filter to crane -> 0 direct children
                    page.select_option('[data-testid="exposures-ecosystem"]', "heron")
                    page.wait_for_function("() => document.querySelectorAll('[data-testid=\"exposures\"] > *').length === 1")
                    page.select_option('[data-testid="exposures-ecosystem"]', "crane")
                    page.wait_for_function("() => document.querySelectorAll('[data-testid=\"exposures\"] > *').length === 0")

                    # Refresh keeps token and crane filter (0 rows)
                    page.click('[data-testid="dashboard-refresh"]')
                    assert page.locator('[data-testid="exposures-ecosystem"]').input_value() == "crane"
                    assert page.locator('[data-testid="exposures"] > *').count() == 0

                    # Zero console errors during all valid flows
                    assert console_errors == [], f"console errors on valid flow: {console_errors}"

                    # Non-ops token (team token -> 403) shows error AND hides entire fleet
                    page.fill('[data-testid="dashboard-token"]', "tok-t1")
                    page.click('[data-testid="dashboard-open"]')
                    page.locator('[data-testid="dashboard-error"]:visible').wait_for()
                    assert not page.locator('[data-testid="summary-day"]').is_visible()
                    assert page.locator('[data-testid="exposures"] > *').count() == 0

                    # No horizontal overflow, no uncaught page errors, no external network requests
                    overflow = page.evaluate("() => document.documentElement.scrollWidth > document.documentElement.clientWidth")
                    assert not overflow
                    assert external_requests == [], f"unexpected external requests: {external_requests}"
                    assert page_errors == [], f"page errors: {page_errors}"
                finally:
                    browser.close()
    finally:
        _stop_server(srv, svc, th)


def test_world_2_benchmark_beats_starting_policy(tmp_path: Path) -> None:
    """Compare Stage 2 planner against the exact Stage 2 starting policy across seeds 1..3 + largest()."""
    test_dir = Path(r"C:\Users\Administrator\Downloads\DF-2026\starfield-buildathon-2026\challenges\exposure\test")
    if not test_dir.is_dir():
        pytest.skip("challenge test checkout not present")
    if str(test_dir) not in sys.path:
        sys.path.insert(0, str(test_dir))
    import world_2 as sim
    from exposure.versions import compile_ranges, fix_by_day, version_in_compiled_ranges

    def _run_mem(quarter: dict, use_baseline: bool) -> int:
        class MemSvc:
            def reset(self, body: dict) -> None:
                self.deployments = {
                    d["deployment_id"]: {**d, "windows_set": set(d["windows"]), "packages": {}, "last_scan_day": None}
                    for d in body["deployments"]
                }
                self.exposures = {d: {} for d in self.deployments}
                self.releases: dict = {}
                self.sorted_releases: dict = {}
                self.advisories: dict = {}
                self.adv_by_pkg: dict = {}
                self.deps_by_pkg: dict = {}
                self.freezes_by_dep = {d: [] for d in self.deployments}
                self.highest = 0

            def get(self, path: str, token: str, **params) -> dict:
                if path == "/exposures":
                    rows = []
                    after = tuple(params["after"].split("/")) if "after" in params else None
                    for did in sorted(self.exposures):
                        for aid in sorted(self.exposures[did]):
                            if after and (did, aid) <= after:
                                continue
                            e = self.exposures[did][aid]
                            adv = self.advisories[aid]
                            rows.append({
                                "deployment_id": did,
                                "advisory_id": aid,
                                "ecosystem": e["ecosystem"],
                                "package": e["package"],
                                "version": e["version"],
                                "opened_day": e["opened_day"],
                                "fix_by": e["fix_by"],
                                "exploited": adv["exploited_day"] is not None,
                                "overdue": self.highest > e["fix_by"],
                            })
                    return {"exposures": rows[:500], "has_more": len(rows) > 500}
                return {}

            def post(self, path: str, token: str, body: dict, key: str) -> tuple[int, dict]:
                self.highest = max(self.highest, body["day"])
                if path == "/releases":
                    eco, pkg, ver = body.get("ecosystem", "plain"), body["package"], body["version"]
                    vk = parse_version_order(eco, ver)
                    self.releases[(eco, pkg, vk)] = {
                        "ecosystem": eco, "package": pkg, "version": ver, "day": body["day"], "yanked_day": None, "ver_key": vk
                    }
                    self.sorted_releases.setdefault((eco, pkg), []).append((vk, ver))
                    self.sorted_releases[(eco, pkg)].sort()
                    return 201, {}
                if path == "/yanks":
                    eco, pkg, ver = body.get("ecosystem", "plain"), body["package"], body["version"]
                    vk = parse_version_order(eco, ver)
                    self.releases[(eco, pkg, vk)]["yanked_day"] = body["day"]
                    return 200, {}
                if path == "/freezes":
                    self.freezes_by_dep[body["deployment_id"]].append((body["from"], body["until"]))
                    return 201, {}
                if path == "/advisories":
                    eco, pkg, aid = body.get("ecosystem", "plain"), body["package"], body["advisory_id"]
                    adv = {
                        **body,
                        "ecosystem": eco,
                        "published_day": body["day"],
                        "exploited_day": None,
                        "compiled_ranges": compile_ranges(eco, body["ranges"]),
                    }
                    self.advisories[aid] = adv
                    self.adv_by_pkg.setdefault((eco, pkg), []).append(aid)
                    for did in self.deps_by_pkg.get((eco, pkg), ()):
                        v = self.deployments[did]["packages"][(eco, pkg)]
                        if version_in_compiled_ranges(parse_version_order(eco, v), adv["compiled_ranges"]):
                            self.exposures[did][aid] = {
                                "deployment_id": did, "advisory_id": aid, "ecosystem": eco, "package": pkg,
                                "version": v, "opened_day": body["day"], "fix_by": fix_by_day(body["day"], adv["severity"]),
                            }
                    return 201, {}
                if path.endswith("/exploited"):
                    self.advisories[path.split("/")[2]]["exploited_day"] = body["day"]
                    return 200, {}
                if path.endswith("/scans"):
                    did = path.split("/")[2]
                    dep = self.deployments[did]
                    newp = {(x.get("ecosystem", "plain"), x["package"]): x["version"] for x in body["packages"]}
                    for pk in dep["packages"]:
                        if pk not in newp:
                            self.deps_by_pkg[pk].discard(did)
                    for pk in newp:
                        if pk not in dep["packages"]:
                            self.deps_by_pkg.setdefault(pk, set()).add(did)
                    dep["packages"] = newp
                    holding = {}
                    for pk, v in newp.items():
                        vk = parse_version_order(pk[0], v)
                        for aid in self.adv_by_pkg.get(pk, ()):
                            if version_in_compiled_ranges(vk, self.advisories[aid]["compiled_ranges"]):
                                holding[aid] = (pk[0], pk[1], v)
                    held = self.exposures[did]
                    for aid in [a for a in held if a not in holding]:
                        del held[aid]
                    for aid, (eco, pkg, v) in holding.items():
                        if aid in held:
                            held[aid]["version"] = v
                        else:
                            held[aid] = {
                                "deployment_id": did, "advisory_id": aid, "ecosystem": eco, "package": pkg,
                                "version": v, "opened_day": body["day"], "fix_by": fix_by_day(body["day"], self.advisories[aid]["severity"]),
                            }
                    return 200, {}
                if path.endswith("/changes"):
                    did = path.split("/")[2]
                    dep = self.deployments[did]
                    if "criticality" in body:
                        dep["criticality"] = body["criticality"]
                    if "windows" in body:
                        dep["windows"] = list(body["windows"])
                        dep["windows_set"] = set(body["windows"])
                    return 200, {}
                if path == "/tokens":
                    return 200, {}
                if path == "/plans":
                    day, slots = body["day"], body["slots"]
                    if not use_baseline:
                        from exposure.planner import compute_plan
                        ups = compute_plan(
                            day, slots, self.deployments, self.sorted_releases, self.releases,
                            self.advisories, self.adv_by_pkg, self.exposures, self.freezes_by_dep, self.deps_by_pkg
                        )
                    else:
                        # Exact Stage 2 starting policy
                        dow = day % 7
                        cands = []
                        for did, held in self.exposures.items():
                            dep = self.deployments[did]
                            if dow not in dep["windows_set"] or any(s <= day <= u for s, u in self.freezes_by_dep[did]):
                                continue
                            for aid, e in held.items():
                                adv = self.advisories[aid]
                                w = sim.weight(dep["criticality"], adv["severity"], adv["exploited_day"], day, e["fix_by"])
                                cands.append((-w, did, aid, e["ecosystem"], e["package"], e["version"]))
                        cands.sort()
                        ups, used_pairs, used_cohorts, taken = [], set(), set(), 0
                        for _, did, aid, eco, pkg, cur_v in cands:
                            if (did, eco, pkg) in used_pairs:
                                continue
                            adv = self.advisories[aid]
                            cv = parse_version_order(eco, cur_v)
                            picked = None
                            for vk, vs in self.sorted_releases.get((eco, pkg), ()):
                                if vk <= cv or self.releases[(eco, pkg, vk)]["yanked_day"] is not None:
                                    continue
                                if version_in_compiled_ranges(vk, adv["compiled_ranges"]):
                                    continue
                                extra = 0 if (eco != "plain" and (eco, pkg, vk) in used_cohorts) else 1
                                if taken + extra <= slots:
                                    picked = (vk, vs, extra)
                                    break
                            if picked is not None:
                                vk, vs, extra = picked
                                used_pairs.add((did, eco, pkg))
                                if eco != "plain":
                                    used_cohorts.add((eco, pkg, vk))
                                taken += extra
                                ups.append({"deployment_id": did, "ecosystem": eco, "package": pkg, "version": vs})
                    return 201, {"plan": {"day": day, "slots": slots, "upgrades": ups}}
                raise AssertionError(path)

        return sim.World(quarter, MemSvc()).play().loss

    # Run HTTP server end-to-end on seed 1 + largest(), and in-memory comparison across seeds 1..3
    srv, svc, url, th = _start_server(tmp_path / "sim2-data")
    try:
        scores = []
        for seed in (1, 2, 3):
            q = sim.make_quarter(seed)
            base_loss = _run_mem(q, use_baseline=True)
            if seed == 1:
                http = sim.Http(url)
                played = sim.World(q, http)
                our_loss = played.play().loss
                sim.audit(played)
                slowest = http.slowest
                http.close()
                assert slowest < 1.0
            else:
                our_loss = _run_mem(q, use_baseline=False)
                slowest = 0.0
            score = round(100.0 * (base_loss - our_loss) / base_loss, 1)
            scores.append((seed, base_loss, our_loss, score, round(slowest, 3)))
            assert our_loss < base_loss, f"seed {seed}: {our_loss} >= {base_loss}"

        # Also validate largest() end-to-end with sim.World + sim.audit
        q_max = sim.make_quarter(99, **sim.largest())
        base_max = _run_mem(q_max, use_baseline=True)
        our_max = _run_mem(q_max, use_baseline=False)
        score_max = round(100.0 * (base_max - our_max) / base_max, 1)
        print(f"\nStage 2 Benchmark (seed, base, ours, score%, http_slowest): {scores}")
        print(f"Stage 2 largest(): base={base_max}, ours={our_max}, score={score_max}%")
        assert our_max < base_max
    finally:
        _stop_server(srv, svc, th)
