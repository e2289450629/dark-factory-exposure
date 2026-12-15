# Dark Factory Architecture & Setup Guide (`FACTORY.md`)

This document explains how to stand up our 3-seat autonomous software factory in **BAND Desktop**, why each design choice was made, what failed during pre-submission iterations, how the factory detects and recovers from defects that pass minimal smoke suites, and the exact measured time and model usage of the submitted run.

Every mandate in [`mandates/`](mandates/) is 100% generic: another team can point these exact three files at any completely different multi-stage software specification with zero edits to the mandates.

---

## 1. Seat Architecture & Ownership

Our factory uses **three distinct, non-overlapping BAND Desktop seats**, each with explicit authority boundaries and its own Git author identity:

| Seat Display Name | Band Handle | Mandate File | Harness & Model | Core Ownership | Hard Prohibitions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Lead Architect** | `lead-architect-df26` | [`mandates/lead-architect.md`](mandates/lead-architect.md) | `Google Antigravity` / `gemini-4-neon` | Stage sequencing, exhaustive clause-by-clause Contract Checklists, verbatim self-contained handoffs, stage sign-off, single final human report | Never edits code, `Dockerfile`, or `RUN.md`; never opens Stage `N+1` until Stage `N` is approved; never sends interim updates to the human |
| **Implementer** | `implementer-df26` | [`mandates/implementer.md`](mandates/implementer.md) | `Google Antigravity` / `gemini-4-neon` | Clean modular production code, `Dockerfile`, `RUN.md`, stage `N-1 -> N` folder copying, chronological Git commits, single host-mode smoke check before `READY` | Never accepts its own work; never touches finalized earlier stage folders; never edits official harness or reads later stages |
| **Verifier** | `verifier-df26` | [`mandates/verifier.md`](mandates/verifier.md) | `Google Antigravity` / `gemini-4-neon` | Parallel independent adversarial spec test authoring (outside result repo), official `--mode isolated` checks, abrupt `SIGKILL` durability, concurrency bursts, live `stage-(N-1) -> stage-N` upgrade tests, headless Chromium UI audits, in-network multi-seed simulator benchmarks, `APPROVE` / `REJECT` verdicts | Never edits production code inside `stage-N/`; never modifies official harness; never reads later stages before current stage sign-off |

### Execution Flow (Per Stage `N`)

```text
Human (single dispatch at t=0, then hands-off)
  │
  ▼
@Lead Architect
  ├── Reads ONLY Stage N spec (+ Stage N simulator if present)
  ├── Distills exhaustive Stage Contract Checklist
  └── Sends complete self-contained handoff (verbatim spec + paths) via explicit jam_send
        │
        ├──────────────────────────────┐  (Parallel work — saves wall-clock time)
        ▼                              ▼
  @Implementer                    @Verifier
  ├── Copies stage-(N-1) -> N     ├── Writes independent adversarial spec suite
  ├── Builds modular service,     │   in external scratch directory (outside repo)
  │   WAL persistence, planner,   ├── Builds differential fuzzing reference model
  │   offline UI (if specified)   └── Builds independent baseline comparator
  ├── Commits with explicit git       (waits for READY; zero containers started yet)
  │   author identity
  ├── Runs 1 host-mode check &
  │   cleans up all containers
  └── Sends READY (commit SHA) ──────► @Verifier (begins immediately; 1 container at a time)
                                       ├── 1. Static audit (SHA, freeze diff, no .git, no creds)
                                       ├── 2. Official `--mode isolated` harness check
                                       ├── 3. Adversarial spec + SIGKILL + 50-way concurrency
                                       ├── 4. Live stage-(N-1) -> stage-N container upgrade
                                       ├── 5. Headless Chromium desktop + mobile UI audit
                                       ├── 6. In-network multi-seed simulator benchmark
                                       └── Cleans up all containers & sends explicit verdict:
                                             ├── REJECT (exact repro + fix criteria) ─► @Implementer fixes
                                             └── APPROVE (verified SHA + metrics)    ─► @Lead Architect ─► Stage N+1
```

---

## 2. How to Stand Up This Factory From Scratch

### Prerequisites
- **BAND Desktop** (`v0.6.3+`) signed in with `band daemon run` (or BAND Desktop GUI open)
- **Google Antigravity CLI** (`agy` `1.5.31+`, authenticated via Google OAuth) — or swap `--transport` / `Harness:` / `Model:` to Codex or Claude Code if preferred
- **Docker** (Linux containers, 2+ vCPU / 3+ GiB available) and **Python 3.12+** with the event harness `.venv` (`httpx`, `playwright`, `pytest`, Chromium)

### Step 1: Prepare isolated workspace & empty result repository

Keep the challenge checkout, mandates, result repository, and external verifier scratch directory strictly separated so independent test harnesses never pollute the submitted repository:

```bash
mkdir -p <WORKSPACE>/band-work/result <WORKSPACE>/band-work/verifier-scratch <WORKSPACE>/band-work/checks
git -C <WORKSPACE>/band-work/result init -b main
cp -r mandates <WORKSPACE>/mandates
```

### Step 2: Create the three BAND seats

Each seat gets its own distinct `--session` scope, explicit Git author identity, unattended permissions, and `--include-default-customizations=false` so personal global rules/skills/memories never leak into the run:

```bash
AGY_BIN="/path/to/agy"   # e.g. C:\Users\<user>\AppData\Local\agy\bin\agy.exe

band agent create \
  --name "Lead Architect" --handle "lead-architect-df26" --session "lead-architect-df26" \
  --description "Lead coordinator and specification architect" \
  --cwd "<WORKSPACE>" --transport acp --acp-registry-id antigravity-acp \
  --spawn-command "$AGY_BIN" --spawn-arg acp \
  --spawn-arg=--dangerously-skip-permissions \
  --spawn-arg=--include-default-customizations=false \
  --runtime-model "gemini-4-neon" \
  --git-author-name "Lead Architect" --git-author-email "lead-architect@darkfactory.local"

band agent create \
  --name "Implementer" --handle "implementer-df26" --session "implementer-df26" \
  --description "Production service, container, and UI implementer" \
  --cwd "<WORKSPACE>" --transport acp --acp-registry-id antigravity-acp \
  --spawn-command "$AGY_BIN" --spawn-arg acp \
  --spawn-arg=--dangerously-skip-permissions \
  --spawn-arg=--include-default-customizations=false \
  --runtime-model "gemini-4-neon" \
  --git-author-name "Implementer" --git-author-email "implementer@darkfactory.local"

band agent create \
  --name "Verifier" --handle "verifier-df26" --session "verifier-df26" \
  --description "Independent adversarial spec verifier and benchmark auditor" \
  --cwd "<WORKSPACE>" --transport acp --acp-registry-id antigravity-acp \
  --spawn-command "$AGY_BIN" --spawn-arg acp \
  --spawn-arg=--dangerously-skip-permissions \
  --spawn-arg=--include-default-customizations=false \
  --runtime-model "gemini-4-neon" \
  --git-author-name "Verifier" --git-author-email "verifier@darkfactory.local"
```

### Step 3: Create a fresh room and dispatch once

```bash
CHAT_ID=$(band chat new --as <owner>/lead-architect-df26 \
  --with <owner>/implementer-df26 \
  --with <owner>/verifier-df26)
band chat add --as <owner>/lead-architect-df26 "$CHAT_ID" "<human-user-id>"
band room rename "$CHAT_ID" "Dark Factory - Exposure Submission"
```

Send **one single message** mentioning `@<owner>/lead-architect-df26` with:
- Exact mandate file paths for all three seats (`mandates/lead-architect.md`, `implementer.md`, `verifier.md`)
- Exact absolute paths to workspace root, read-only challenge checkout, empty result repository, external verification scratch directory, and check output directory
- Stage spec file paths (`stage-1.md` to `stage-4.md`) and official harness commands (`--mode host` and `--mode isolated`)
- Strict zero-intervention instruction

From that point onward, send **zero human messages** until `Lead Architect` posts the final completion summary.

---

## 3. Key Design Choices & Why They Worked

1. **Parallel Adversarial Test Authoring (`Verifier` works while `Implementer` builds):**  
   Shipped checks only cover 3%–9% of the graded suite. Instead of leaving `Verifier` idle during implementation, `Lead Architect` dispatches the verbatim spec and checklist to both seats simultaneously. While `Implementer` writes `stage-N/`, `Verifier` builds a full independent spec test suite, differential fuzzing oracle, and independent baseline simulator in an external scratch directory. This cut wall-clock time while catching deep edge cases.
2. **External Verification Scratch Isolation:**  
   All adversarial tests, reference oracles, and benchmark scripts live outside `band-work/result/`. The submitted repository stays clean, modular, and strictly production-focused (`stage-1/`–`stage-4/` only), while judges can see every single test run and result in `room.json`.
3. **Explicit Room Messaging Protocol (`jam_send` / `band send` before `jam_no_reply`):**  
   Every handoff, `READY`, `REJECT`, and `APPROVE` is sent explicitly with real Band `@mentions` (`@[[participant-id]]`). Agents never rely on implicit turn-end text and never call `jam_no_reply` before posting a required room message.
4. **In-Network Isolated Benchmarking (`df-harness-runner` on `--internal`):**  
   All latency and multi-seed simulation benchmarks run container-to-container inside Docker's `--internal` network under exact grading resource limits (`--cpus 2 --memory 3g`), eliminating host-to-VM port-forwarding jitter and guaranteeing zero runtime internet reliance.
5. **Strict Container Serialization:**  
   Only one container check runs at a time, and every seat tears down its containers/networks/temp images before handing off. Zero CPU/memory contention occurred across all four stages.
6. **Zero-External-Dependency Modular Service Architecture:**  
   `Implementer` chose pure Python 3.12 standard library across 9–10 cleanly separated modules (`errors.py`, `versions.py`, `validation.py`, `storage.py`, `planner.py`, `service.py`, `dashboard.py`, `server.py`, `main.py`). Images build offline-safe in seconds, boot to `/health` in `~0.02 s`, use `< 170 MiB` RAM even on max-volume 180-day quarters, and have zero third-party dependency drift.

---

## 4. What We Tried That Failed (Pre-Submission Factory Iterations)

Before running the clean submitted room, we iterated on our factory setup and fixed four real failure modes:

1. **Toy Track Windows Isolated-Mode Path Bug:**  
   On Windows hosts, `harness/cli.py` passed `challenges\...\stage_N` with Windows backslashes into the Linux `df-harness-runner` container. Rather than modifying the official kickoff checkout (keeping `suite_digest` 100% pristine), we added a small local `.venv\Lib\site-packages\sitecustomize.py` shim that normalizes only `challenges\...` to forward slashes when invoking `docker run ... df-harness-runner`.
2. **Iteration 1 (Codex `gpt-6-luna`) — Host-Bridge NAT Jitter False Rejections:**  
   In Iteration 1, `Verifier` caught a real >1s full-table SQLite rewrite timeout on Stage 1 (driving a 43.8% loss reduction after `Implementer` moved to incremental persistence). However, `Verifier` ran its simulator from the Windows host across Docker Desktop's NAT port bridge and imposed an arbitrary `<= 0.5 s` cap; occasional `0.83–0.87 s` Windows NAT spikes occurred even when container-side request tracing showed `45 ms`, stalling Stage 1 for 40+ minutes.  
   **Fix:** Updated `verifier.md` to benchmark strictly inside the Docker `--internal` network and evaluate against the specification's real `1.0 s` timeout.
3. **Iteration 2 — Provider Quota Wall & Band ACP `jam_no_reply` Deadlock:**  
   The host ChatGPT Codex account hit its monthly usage cap mid-iteration, so we switched to Band's native **Google Antigravity ACP** runtime. During our first ACP iteration, `Verifier` called `jam_no_reply` early in its turn while starting tests and later expected its final assistant text to post its verdict — Band suppressed the final response because `jam_no_reply` had already been invoked, silently stalling the room. We also noted a cross-model Claude seat burned 11% weekly quota in a single stage (risking mid-Stage 4 exhaustion).  
   **Fix:** Added the explicit **Room Messaging Protocol** to all three mandates (always post via `jam_send`/`band send`, never call `jam_no_reply` before sending) and standardized all three seats on `gemini-4-neon` (high weekly quota headroom + 1M context window).
4. **Global Configuration Leakage Prevention:**  
   To satisfy the rule that external `AGENTS.md` / `GEMINI.md` / memories count as part of a seat's mandate, we passed `--include-default-customizations=false` on every ACP seat and started the final submission run in a brand-new BAND room and brand-new empty Git repository.

---

## 5. How the Factory Catches & Recovers From Bad Work (Submitted Run Evidence)

The submitted run demonstrates genuine independent review changing production code **even after all official shipped checks passed**:

1. **Initial Stage 4 Delivery (`2c52537`, `18:11:07 UTC`):**  
   `Implementer`'s Stage 4 service passed **32/32 official isolated checks** (`s4-ver-01`, `claimed_stage=4`), **7/7 independent adversarial spec tests** (amendments, withdrawals, 14-day late scans, bitemporal `(as_of, known)`, accepted risk, `SIGKILL`, 50-way concurrency, Playwright UI), and **1/1 live Stage 3 -> Stage 4 upgrade**.
2. **Real Defect Caught by `Verifier` (`REJECT`, `18:21:15 UTC`):**  
   During the in-network Docker `world_4.py` benchmark (`--cpus 2 --memory 3g`), `Verifier` reproduced three separate `> 1.0 s` per-request timeouts on trivial `O(1)` endpoints (`POST /deployments/d129/changes`, `POST /deployments/d110/scans`, `POST /releases`). `Verifier` diagnosed the exact root cause: `stage-4/exposure/storage.py` called blocking `os.fdatasync()` on every single `POST` append (11,000–31,000 appends/quarter), triggering OverlayFS/ext4 `jbd2` metadata journal stalls — and caught why `Implementer`'s unit test missed it (`test_stage4.py` had stubbed `store.sync`).
3. **Surgical Recovery (`db337cc`, `18:29:21 UTC`) & Verification (`APPROVE`, `18:42:36 UTC`):**  
   `Implementer` modified strictly `stage-4/exposure/storage.py` and `stage-4/tests/test_stage4.py` (leaving `stage-1/`–`stage-3/` 100% frozen), keeping synchronous unbuffered POSIX `os.write()` of every CRC32-framed WAL batch before HTTP responses and fsynced atomic snapshots on `reset`/`import`/`close`. `Verifier` re-ran isolated official checks (`s4-ver-02`: 32/32 PASS), abrupt `SIGKILL` crash-restart durability (PASS), and all 6 full `world_4.py` quarters across all 4 profiles + `largest()` (**87,970 HTTP calls, 261 bitemporal `knew_pairs`, 0 timeouts, `p50 ~0.59 ms`, `p99 <= 15.54 ms`, worst-case `339.62 ms`, mean score `69.85`**), then issued `APPROVE`.

---

## 6. Measured Delivery Time, Token / Quota Usage, and Cost

### Per-Stage Wall-Clock Timeline (from `room.json`, `2026-12-15`)

| Phase | Start (UTC) | End (UTC) | Duration | Commits Produced | Outcome |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Human Dispatch -> Stage 1 Handoff | `16:35:30` | `16:40:33` | `5m 03s` | — | Spec 1 analyzed & dispatched |
| **Stage 1** (Build + Isolated Verify) | `16:40:33` | `17:01:27` | `20m 54s` | `5c67362` (2,527 prod LOC) | **APPROVE** (1st attempt) |
| **Stage 2** (Handoff + Build + Verify) | `17:01:27` | `17:19:38` | `18m 11s` | `68a5e59` (3,946 prod LOC) | **APPROVE** (1st attempt) |
| **Stage 3** (Handoff + Build + Verify) | `17:19:38` | `17:45:04` | `25m 26s` | `f23aac0` (4,842 prod LOC) | **APPROVE** (1st attempt) |
| **Stage 4** (Build + `REJECT` + Fix + Verify) | `17:45:04` | `18:42:36` | `57m 32s` | `2c52537`, `db337cc` (6,043 prod LOC) | **REJECT -> FIX -> APPROVE** |
| Final Completion Report | `18:42:36` | `18:44:22` | `1m 46s` | — | Clean shutdown, 0 caveats |
| **Total Agent Delivery Time** | **`16:40:32`** | **`18:44:22`** | **`2h 03m 50s`** | **5 chronological commits** | **4/4 stages verified** |

### Model Usage & Cost Accounting

- **`usage.json` note:** As documented in the participant guide, `python -m harness usage` parses only Claude Code (`~/.claude*`) and Codex (`~/.codex*`) session logs. Because all three seats in our submitted run executed on **Google Antigravity ACP (`agy 1.5.31`, model `gemini-4-neon`)**, `usage.json` accurately records `0` Claude/Codex sessions (with earlier pre-submission Codex practice sessions excluded via `--exclude`).
- **Measured Antigravity ACP Consumption (this submitted run):**
  - **Model:** `gemini-4-neon` (1,048,576-token context window) on all 3 seats
  - **Peak session context observed in Band telemetry:** `Lead Architect` `~71K` tokens; `Implementer` `~359K` tokens (Stage 4 repair); `Verifier` `~347K` tokens (Stage 4 multi-profile verification)
  - **Account Quota Impact (`agy usage` before vs after run):** Gemini weekly plan limit moved from `81%` remaining (`16:33 UTC`) to `78%` remaining (`18:52 UTC`) — **`3%` of weekly quota total across all 4 stages and 3 seats**
  - **Marginal API Spend:** `$0.00` (covered under existing Google Antigravity plan; no paid external API calls; zero outbound network calls by any built service)
  - **Host Hardware:** Local Windows workstation with Docker Desktop (Linux containers capped at official `2 vCPU / 3 GiB` limits for every isolated verification and benchmark run).

---

## 7. Multi-Stage Exposure Benchmark Summary

All benchmarks below were executed by `Verifier` inside `df-harness-runner` on an `--internal` Docker network against containers capped at `--cpus 2 --memory 3g`, scored with `challenges/exposure/test/held.py` against independent starting-policy reference implementations (`0.0` = starting policy, higher = lower quarter loss):

| Stage | Quarters Tested | Profiles Covered | Total HTTP Calls | Mean Score (vs Baseline) | Max-Volume (`largest`) Score | Worst In-Network Latency (`< 1,000 ms`) | Audit Errors |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| **Stage 1** | 6 | 5 default + `largest` | 35,599 | **52.63** | **67.5** | `857.68 ms` (`p50 ~1.6 ms`) | 0 |
| **Stage 2** | 6 | 5 default + `largest` | 45,873 | **62.85** | **63.9** | `884.32 ms` (`p50 ~1.7 ms`) | 0 |
| **Stage 3** | 7 | `standard`, `shared`, `staggered` + `largest` | 86,005 | **74.67** | **80.7** | `888.07 ms` (`p50 ~1.7 ms`) | 0 |
| **Stage 4** | 6 | `standard`, `shared`, `staggered`, `interrupted` + `largest` | 87,970 | **69.85** | **73.2** | **`339.62 ms`** (`p50 ~0.59 ms`) | 0 |
| **Stage-Weighted Composite** | **25** | **All profiles** | **255,447** | **68.17** *(1:2:3:4 weighted)* | — | **All `< 1.0 s`** | **0** |
