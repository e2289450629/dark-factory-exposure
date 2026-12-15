"""HTTP/1.1 keep-alive server and router for Exposure Stage 4."""
from __future__ import annotations

import json
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from .dashboard import DASHBOARD_HTML
from .errors import ApiError, not_found, validation_failed
from .service import ExposureService

_MAX_BODY_BYTES = 64 * 1024 * 1024  # 64 MiB safety cap (allows large state imports)
_DASHBOARD_BYTES = DASHBOARD_HTML.encode("utf-8")


class ExposureHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 256

    def __init__(self, server_address: tuple[str, int], service: ExposureService):
        self.service = service
        super().__init__(server_address, ExposureRequestHandler)

    def process_request_thread(self, request: socket.socket, client_address: Any) -> None:
        try:
            request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        super().process_request_thread(request, client_address)


class ExposureRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: ExposureHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _read_body(self) -> bytes:
        te = self.headers.get("Transfer-Encoding", "")
        if "chunked" in te.lower():
            chunks: list[bytes] = []
            total = 0
            while True:
                line = self.rfile.readline(65536)
                if not line:
                    raise validation_failed("unexpected EOF in chunked request body")
                size_str = line.split(b";", 1)[0].strip()
                try:
                    size = int(size_str, 16)
                except ValueError:
                    raise validation_failed("invalid chunk size") from None
                if size < 0:
                    raise validation_failed("negative chunk size")
                if size == 0:
                    while True:
                        trailer = self.rfile.readline(65536)
                        if not trailer or trailer in (b"\r\n", b"\n"):
                            break
                    break
                total += size
                if total > _MAX_BODY_BYTES:
                    raise validation_failed("request body too large")
                data = self.rfile.read(size)
                if len(data) != size:
                    raise validation_failed("truncated chunked request body")
                chunks.append(data)
                crlf = self.rfile.read(2)
                if crlf != b"\r\n":
                    raise validation_failed("malformed chunk framing")
            return b"".join(chunks)

        cl_headers = self.headers.get_all("Content-Length") or []
        if not cl_headers:
            return b""
        if len(cl_headers) > 1:
            raise validation_failed("multiple Content-Length headers")
        try:
            length = int(cl_headers[0].strip())
        except ValueError:
            raise validation_failed("invalid Content-Length header") from None
        if length < 0 or length > _MAX_BODY_BYTES:
            raise validation_failed("invalid Content-Length value")
        if length == 0:
            return b""
        data = self.rfile.read(length)
        if len(data) != length:
            raise validation_failed("incomplete request body")
        return data

    def _send_json(self, status: int, payload: dict[str, Any] | None) -> None:
        if status == 204 or payload is None:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _dispatch(self, method: str) -> None:
        svc = self.server.service
        parsed = urlsplit(self.path)
        raw_path = parsed.path
        raw_segments = raw_path.split("/")
        auth_headers = self.headers.get_all("Authorization") or []
        idem_headers = self.headers.get_all("Idempotency-Key") or []

        raw_body = b""
        if method in ("POST", "PUT", "PATCH"):
            raw_body = self._read_body()
        else:
            if self.headers.get("Content-Length") or self.headers.get("Transfer-Encoding"):
                self._read_body()

        if raw_path == "/health":
            if method != "GET":
                raise ApiError(405, "method_not_allowed", "GET required for /health")
            status, body = svc.handle_health()
            self._send_json(status, body)
            return

        if raw_path == "/dashboard":
            if method != "GET":
                raise ApiError(405, "method_not_allowed", "GET required for /dashboard")
            self._send_html(200, _DASHBOARD_BYTES)
            return

        if raw_path == "/_test/reset":
            if method != "POST":
                raise ApiError(405, "method_not_allowed", "POST required for /_test/reset")
            status, body = svc.handle_reset(raw_body)
            self._send_json(status, body)
            return

        if raw_path == "/_test/export":
            if method != "GET":
                raise ApiError(405, "method_not_allowed", "GET required for /_test/export")
            status, body = svc.handle_export()
            self._send_json(status, body)
            return

        if raw_path == "/_test/import":
            if method != "POST":
                raise ApiError(405, "method_not_allowed", "POST required for /_test/import")
            status, body = svc.handle_import(raw_body)
            self._send_json(status, body)
            return

        if raw_path == "/tokens":
            if method != "POST":
                raise ApiError(405, "method_not_allowed", "POST required for /tokens")
            status, body = svc.handle_post_tokens(auth_headers, idem_headers, raw_body)
            self._send_json(status, body)
            return

        if raw_path == "/releases":
            if method != "POST":
                raise ApiError(405, "method_not_allowed", "POST required for /releases")
            status, body = svc.handle_post_releases(auth_headers, idem_headers, raw_body)
            self._send_json(status, body)
            return

        if raw_path == "/yanks":
            if method != "POST":
                raise ApiError(405, "method_not_allowed", "POST required for /yanks")
            status, body = svc.handle_post_yanks(auth_headers, idem_headers, raw_body)
            self._send_json(status, body)
            return

        if raw_path == "/freezes":
            if method != "POST":
                raise ApiError(405, "method_not_allowed", "POST required for /freezes")
            status, body = svc.handle_post_freezes(auth_headers, idem_headers, raw_body)
            self._send_json(status, body)
            return

        if raw_path == "/acceptances":
            if method != "POST":
                raise ApiError(405, "method_not_allowed", "POST required for /acceptances")
            status, body = svc.handle_post_acceptances(auth_headers, idem_headers, raw_body)
            self._send_json(status, body)
            return

        if raw_path == "/advisories":
            if method != "POST":
                raise ApiError(405, "method_not_allowed", "POST required for /advisories")
            status, body = svc.handle_post_advisories(auth_headers, idem_headers, raw_body)
            self._send_json(status, body)
            return

        if len(raw_segments) == 3 and raw_segments[0] == "" and raw_segments[1] == "advisories" and raw_segments[2] != "":
            if method != "GET":
                raise ApiError(405, "method_not_allowed", "GET required for /advisories/{advisory_id}")
            status, body = svc.handle_get_advisory(unquote(raw_segments[2]), auth_headers)
            self._send_json(status, body)
            return

        if (
            len(raw_segments) == 4
            and raw_segments[0] == ""
            and raw_segments[1] == "advisories"
            and raw_segments[2] != ""
            and raw_segments[3] == "exploited"
        ):
            if method != "POST":
                raise ApiError(405, "method_not_allowed", "POST required for /advisories/{advisory_id}/exploited")
            status, body = svc.handle_post_advisory_exploited(
                unquote(raw_segments[2]), auth_headers, idem_headers, raw_body
            )
            self._send_json(status, body)
            return

        if (
            len(raw_segments) == 4
            and raw_segments[0] == ""
            and raw_segments[1] == "advisories"
            and raw_segments[2] != ""
            and raw_segments[3] == "amendments"
        ):
            if method != "POST":
                raise ApiError(405, "method_not_allowed", "POST required for /advisories/{advisory_id}/amendments")
            status, body = svc.handle_post_advisory_amendment(
                unquote(raw_segments[2]), auth_headers, idem_headers, raw_body
            )
            self._send_json(status, body)
            return

        if (
            len(raw_segments) == 4
            and raw_segments[0] == ""
            and raw_segments[1] == "advisories"
            and raw_segments[2] != ""
            and raw_segments[3] == "withdrawal"
        ):
            if method != "POST":
                raise ApiError(405, "method_not_allowed", "POST required for /advisories/{advisory_id}/withdrawal")
            status, body = svc.handle_post_advisory_withdrawal(
                unquote(raw_segments[2]), auth_headers, idem_headers, raw_body
            )
            self._send_json(status, body)
            return

        if len(raw_segments) == 3 and raw_segments[0] == "" and raw_segments[1] == "deployments" and raw_segments[2] != "":
            if method != "GET":
                raise ApiError(405, "method_not_allowed", "GET required for /deployments/{deployment_id}")
            query_items = parse_qsl(parsed.query, keep_blank_values=True) if parsed.query else []
            status, body = svc.handle_get_deployment(unquote(raw_segments[2]), auth_headers, query_items)
            self._send_json(status, body)
            return

        if (
            len(raw_segments) == 4
            and raw_segments[0] == ""
            and raw_segments[1] == "deployments"
            and raw_segments[2] != ""
            and raw_segments[3] == "scans"
        ):
            if method != "POST":
                raise ApiError(405, "method_not_allowed", "POST required for /deployments/{deployment_id}/scans")
            status, body = svc.handle_post_scan(
                unquote(raw_segments[2]), auth_headers, idem_headers, raw_body
            )
            self._send_json(status, body)
            return

        if (
            len(raw_segments) == 4
            and raw_segments[0] == ""
            and raw_segments[1] == "deployments"
            and raw_segments[2] != ""
            and raw_segments[3] == "changes"
        ):
            if method != "POST":
                raise ApiError(405, "method_not_allowed", "POST required for /deployments/{deployment_id}/changes")
            status, body = svc.handle_post_change(
                unquote(raw_segments[2]), auth_headers, idem_headers, raw_body
            )
            self._send_json(status, body)
            return

        if raw_path == "/exposures":
            if method != "GET":
                raise ApiError(405, "method_not_allowed", "GET required for /exposures")
            query_items = parse_qsl(parsed.query, keep_blank_values=True) if parsed.query else []
            status, body = svc.handle_get_exposures(auth_headers, query_items)
            self._send_json(status, body)
            return

        if raw_path == "/plans":
            if method != "POST":
                raise ApiError(405, "method_not_allowed", "POST required for /plans")
            status, body = svc.handle_post_plans(auth_headers, idem_headers, raw_body)
            self._send_json(status, body)
            return

        if raw_path == "/summary":
            if method != "GET":
                raise ApiError(405, "method_not_allowed", "GET required for /summary")
            query_items = parse_qsl(parsed.query, keep_blank_values=True) if parsed.query else []
            status, body = svc.handle_get_summary(auth_headers, query_items)
            self._send_json(status, body)
            return

        raise not_found(f"unknown route: {raw_path}")

    def _handle_method(self, method: str) -> None:
        try:
            self._dispatch(method)
        except ApiError as err:
            self._send_json(err.status, err.to_dict())
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception as exc:  # pragma: no cover
            self.close_connection = True
            self._send_json(500, {"error": {"code": "internal_error", "message": str(exc)}})

    def do_GET(self) -> None:
        self._handle_method("GET")

    def do_POST(self) -> None:
        self._handle_method("POST")

    def do_PUT(self) -> None:
        self._handle_method("PUT")

    def do_PATCH(self) -> None:
        self._handle_method("PATCH")

    def do_DELETE(self) -> None:
        self._handle_method("DELETE")
