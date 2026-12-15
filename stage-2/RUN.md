# Exposure — Stage 2

## Build and Run (Docker)

Run from the `stage-2` directory:

```bash
docker build -t exposure-stage-2 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-2
```

The service listens on `0.0.0.0:$PORT` (default `8080`), serves `GET /health` (`200`) and the offline operations dashboard at `GET /dashboard`, requires no outbound network access at runtime, supports importing Stage 1 and Stage 2 exports via `POST /_test/import`, and persists state durably under `/app/data` across container restarts.

## Run Locally (Python 3.12+)

```bash
PORT=8080 DATA_DIR=./data python -m exposure.main
```
