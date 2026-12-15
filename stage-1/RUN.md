# Exposure — Stage 1

## Build and Run (Docker)

Run from the `stage-1` directory:

```bash
docker build -t exposure-stage-1 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-1
```

The service listens on `0.0.0.0:$PORT` (default `8080`), serves `GET /health` with `200`, requires no outbound network access at runtime, and persists state durably under `/app/data` across container restarts.

## Run Locally (Python 3.12+)

```bash
PORT=8080 DATA_DIR=./data python -m exposure.main
```
