"""Application entrypoint for Exposure Stage 4 HTTP service."""
from __future__ import annotations

import os
import signal
import sys
import threading

from .server import ExposureHTTPServer
from .service import ExposureService


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    host = os.environ.get("HOST", "0.0.0.0")
    data_dir = os.environ.get("DATA_DIR", "/app/data")

    service = ExposureService(data_dir)
    server = ExposureHTTPServer((host, port), service)

    def _shutdown(signum: int, _frame: object) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()
        service.close()


if __name__ == "__main__":
    main()
    sys.exit(0)
