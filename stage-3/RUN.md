# Exposure — Stage 3

## Build and Run (Docker)

Run from the `stage-3` directory:

```bash
docker build -t exposure-stage-3 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-3
```

The service listens on `0.0.0.0:$PORT` (default `8080`), serves `GET /health` (`200`) and the offline operations dashboard at `GET /dashboard`, enforces release `requires`, `via` reachability, coupled-requirement shared-slot plans, and `as_of` historical queries, supports importing Stage 1, Stage 2, and Stage 3 exports via `POST /_test/import`, requires no outbound network access at runtime, and persists state durably under `/app/data` across container restarts.

## Run Locally (Python 3.12+)

```bash
PORT=8080 DATA_DIR=./data python -m exposure.main
```
