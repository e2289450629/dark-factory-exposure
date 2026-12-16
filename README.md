# Dark Factory — Exposure (Stages 1–4)

**Team:** Xuliu Tang  
**Track:** `exposure`  
**Factory:** 3-Seat Autonomous Software Factory on BAND Desktop (`Lead Architect`, `Implementer`, `Verifier`)  
**Harness & Model:** Google Antigravity ACP (`gemini-4-neon`) across all 3 seats  
**Autonomy:** Single human dispatch at start of run; zero human steering, hints, approvals, or manual edits inside `stage-1/`–`stage-4/`

---

## Summary of Results

All four stages of `exposure` were built sequentially in a single fresh BAND room, starting from an empty result repository, with strict per-stage freeze boundaries and independent verification in isolated Docker containers (`--internal`, 2 vCPU, 3 GiB RAM, no outbound network).

| Stage | Folder | Final Verified Commit | Isolated Official Check (`--mode isolated`) | Independent Spec / Durability / UI / Upgrade | In-Network `world_N.py` Benchmark vs Starting Policy |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Stage 1** | [`stage-1/`](stage-1/) | `5c67362` | **PASS** (`8/8`, `claimed_stage=1`, no overshoot) | 20/20 adversarial spec, 220-step diff fuzz, 50-way concurrency, `SIGKILL` durability | **6/6 PASS**, mean score **52.63** (`largest`: **67.5**), worst `857.68 ms` |
| **Stage 2** | [`stage-2/`](stage-2/) | `68a5e59` | **PASS** (`8/8` + `12/12`, `claimed_stage=2`, no overshoot) | 11/11 spec (4 ecosystems), Playwright desktop+mobile `/dashboard` audit, live `stage-1 -> stage-2` upgrade, `SIGKILL` | **6/6 PASS**, mean score **62.85** (`largest`: **63.9**), worst `884.32 ms` |
| **Stage 3** | [`stage-3/`](stage-3/) | `f23aac0` | **PASS** (`8/8` + `12/12` + `6/6`, `claimed_stage=3`, no overshoot) | 7/7 spec (`requires`, `via`, coupled plans, `as_of`), live `stage-2 -> stage-3` upgrade, Playwright regression, `SIGKILL` | **7/7 PASS** (`standard`/`shared`/`staggered` + `largest`), mean score **74.67** (`largest`: **80.7**), worst `888.07 ms` |
| **Stage 4** | [`stage-4/`](stage-4/) | `db337cc` | **PASS** (`8/8` + `12/12` + `6/6` + `6/6`, `claimed_stage=4`, no overshoot) | 7/7 spec (amendments, withdrawals, late exploits/scans, bitemporal `as_of`/`known`, acceptances), live `stage-3 -> stage-4` upgrade, `SIGKILL` | **6/6 PASS** (`standard`/`shared`/`staggered`/`interrupted` + `largest`, 87,970 calls), mean score **69.85** (`largest`: **73.2**), `p50 ~0.59 ms`, worst **`339.62 ms`** |

- **Total agent delivery time (first to last agent message in `room.json`):** `2h 03m 50s` (`16:40:32 UTC` to `18:44:22 UTC`, `2026-12-15`)
- **Stage 4 real review-driven repair:** Initial Stage 4 commit `2c52537` passed 32/32 official isolated checks, but `Verifier` caught real `> 1.0 s` OverlayFS `os.fdatasync()` tail stalls during `world_4.py` benchmarking and issued `REJECT`. `Implementer` resolved it strictly inside `stage-4/` in commit `db337cc`, cutting worst-case in-network latency to `339.62 ms` (`p99 <= 15.54 ms`) while keeping abrupt `SIGKILL` crash durability intact.

---

## Repository Layout

```text
.
├── README.md          # This file: overview, results, and verification commands
├── FACTORY.md         # Complete setup guide, seat architecture, iterations, costs & failure recovery
├── mandates/          # Generic, reusable standing mandates for all 3 BAND seats
│   ├── lead-architect.md
│   ├── implementer.md
│   └── verifier.md
├── room.json          # Full unchanged BAND Console session download for this run
├── usage.json         # Output of `python -m harness usage` (ACP usage detailed in FACTORY.md)
├── stage-1/           # Complete standalone Stage 1 service (Dockerfile, RUN.md, source, tests)
├── stage-2/           # Stage 1 extended to Stage 2 (+ 4 ecosystems, yanks, freezes, /dashboard)
├── stage-3/           # Stage 2 extended to Stage 3 (+ release requirements, via, as_of history)
└── stage-4/           # Stage 3 extended to Stage 4 (+ amendments, withdrawals, late scans, bitemporal known, acceptances)
```

---

## Quick Start & Verification

### 1. Run any stage container directly

Each stage folder is a self-contained, zero-external-dependency Python 3.12 Docker image with its own `Dockerfile` and `RUN.md`. For example, to run Stage 4:

```bash
cd stage-4
docker build -t exposure-stage-4 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-4
```

Check readiness and open the offline Operations Dashboard (Stages 2–4):
- Health endpoint: `http://127.0.0.1:8080/health`
- Browser dashboard: `http://127.0.0.1:8080/dashboard` (100% locally served, zero external CDN/font requests)

### 2. Run the official hackathon harness checks

From the official `starfield-buildathon-2026` kickoff checkout:

```bash
# Offline gate checks (layout, mandates, generic vocabulary, room.json, credentials)
python -m harness check /path/to/this-repo --track exposure

# Full isolated grading check across all four stages (no outbound network, 2 vCPU / 3 GiB)
python -m harness run --track exposure --repo /path/to/this-repo --all --mode isolated
```

Expected output:
- `stage-1/`: claims stage 1 on the shipped checks
- `stage-2/`: claims stage 2 on the shipped checks
- `stage-3/`: claims stage 3 on the shipped checks
- `stage-4/`: claims stage 4 on the shipped checks

See [`FACTORY.md`](FACTORY.md) for the complete architecture, seat creation commands, design rationale, iteration lessons, and measured resource usage.

---

## License

This repository and its submitted artifacts are released under the [MIT License](LICENSE).
