# Exposure Service — Stage 4

HTTP service implementing the Exposure Stage 4 specification (multi-ecosystem packages and version ordering, release requirements and `via` reachability, coupled-requirement shared-slot planning, yanks, freezes, advisory amendments and withdrawals, late exploit flags, late scans and moment-ordered exposure timelines, bitemporal `as_of`/`known` queries, accepted risk, live Stage 1–3 state import/upgrade, crash-durable local persistence, and the offline Operations Dashboard at `/dashboard`).

## Build and Run (Docker)

From this directory (`stage-4/`):

```bash
docker build -t exposure-stage-4 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-4
```

Verify readiness:

```bash
curl -sS http://127.0.0.1:8080/health
```

Open the operations dashboard in a browser at `http://127.0.0.1:8080/dashboard`.

State is persisted inside the container at `/app/data` (override via `DATA_DIR` if needed) using atomic snapshot replacement and a CRC-framed write-ahead log (`wal.log`), surviving abrupt container restarts without losing acknowledged responses.
