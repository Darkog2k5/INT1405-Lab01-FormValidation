"""Python 3 standard-library HTTP server for INT1405 Lab 01.

Minh họa kiến trúc Client–Server Form-Validation Split Layout nhằm ẩn độ trễ
mạng WAN (Latency Hiding), đồng thời bắt buộc Server-side Security Re-validation
để chống bypass JavaScript / client tampering.
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import threading
import time
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from validation import MAX_PAYLOAD_BYTES, validate_registration_payload

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"


class UserStore:
    """Kho lưu trữ người dùng trong bộ nhớ (thread-safe) để kiểm tra trùng lặp."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._users: list[dict[str, Any]] = []

    def add_user(self, record: dict[str, Any]) -> tuple[bool, dict[str, str]]:
        """Thêm người dùng mới nếu username và email chưa tồn tại."""
        with self._lock:
            conflicts: dict[str, str] = {}
            uname_lower = record["username"].lower()
            email_lower = record["email"].lower()
            for existing in self._users:
                if existing["username"].lower() == uname_lower:
                    conflicts["username"] = f"Tên đăng nhập '{record['username']}' đã tồn tại."
                if existing["email"].lower() == email_lower:
                    conflicts["email"] = f"Email '{record['email']}' đã được đăng ký."
            if conflicts:
                return False, conflicts

            stored = {
                "id": len(self._users) + 1,
                "username": record["username"],
                "email": record["email"],
                "age": record["age"],
                "phone": record["phone"],
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            self._users.append(stored)
            return True, stored

    def list_users(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._users)

    def reset(self) -> None:
        with self._lock:
            self._users.clear()


class LabHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer mở rộng giữ cấu hình WAN latency và UserStore."""

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        default_latency_ms: int = 800,
    ) -> None:
        super().__init__(server_address, handler_cls)
        self.default_latency_ms = max(0, min(5000, default_latency_ms))
        self.user_store = UserStore()


class FormValidationHandler(BaseHTTPRequestHandler):
    """HTTP request handler phục vụ Static UI và REST API kiểm tra đăng ký."""

    server: LabHTTPServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:
        """Ghi log gọn gàng kèm timestamp để dễ quan sát khi demo."""
        ts = datetime.now().strftime("%H:%M:%S")
        print(f"[{ts}] {self.address_string()} - {format % args}")

    def _send_json(self, status: HTTPStatus, body: dict[str, Any]) -> None:
        encoded = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Validation-Authority", "server-revalidated")
        self.end_headers()
        self.wfile.write(encoded)

    def _send_static_file(self, relative_path: str) -> None:
        safe_path = (STATIC_DIR / relative_path).resolve()
        if not str(safe_path).startswith(str(STATIC_DIR.resolve())) or not safe_path.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Không tìm thấy tài nguyên tĩnh."})
            return

        content = safe_path.read_bytes()
        mime_type, _ = mimetypes.guess_type(str(safe_path))
        if mime_type is None:
            mime_type = "application/octet-stream"
        if mime_type.startswith("text/") or mime_type == "application/javascript":
            mime_type = f"{mime_type}; charset=utf-8"

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", mime_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(content)

    def _get_effective_latency_ms(self) -> int:
        header_val = self.headers.get("X-Simulated-Latency-Ms")
        if header_val is not None:
            try:
                parsed = int(header_val)
                return max(0, min(5000, parsed))
            except ValueError:
                pass
        return self.server.default_latency_ms

    def _read_json_body(self) -> tuple[Any | None, tuple[HTTPStatus, dict[str, Any]] | None]:
        content_length_raw = self.headers.get("Content-Length")
        if content_length_raw is None:
            return None, (
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "message": "Thiếu header Content-Length.", "errors": {"payload": "Body trống."}},
            )
        try:
            content_length = int(content_length_raw)
        except ValueError:
            return None, (
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "message": "Content-Length không hợp lệ.", "errors": {"payload": "Header không hợp lệ."}},
            )

        if content_length < 0 or content_length > MAX_PAYLOAD_BYTES:
            return None, (
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {
                    "ok": False,
                    "message": f"Payload vượt quá giới hạn an toàn ({MAX_PAYLOAD_BYTES} bytes).",
                    "errors": {"payload": f"Kích thước tối đa là {MAX_PAYLOAD_BYTES} bytes."},
                    "revalidated_on_server": True,
                },
            )

        raw_bytes = self.rfile.read(content_length)
        try:
            data = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, (
                HTTPStatus.BAD_REQUEST,
                {
                    "ok": False,
                    "message": "JSON không hợp lệ hoặc bị hỏng cú pháp.",
                    "errors": {"payload": "Không thể phân tích chuỗi JSON."},
                    "revalidated_on_server": True,
                },
            )
        return data, None

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path in ("/", "/index.html"):
            self._send_static_file("index.html")
        elif path.startswith("/static/"):
            self._send_static_file(path[len("/static/"):])
        elif path == "/api/v1/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "default_wan_latency_ms": self.server.default_latency_ms,
                    "registered_users": len(self.server.user_store.list_users()),
                },
            )
        elif path == "/api/v1/users":
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "users": self.server.user_store.list_users()},
            )
        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Endpoint không tồn tại."})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/v1/reset":
            self.server.user_store.reset()
            self._send_json(HTTPStatus.OK, {"ok": True, "message": "Đã đặt lại danh sách tài khoản."})
            return

        if path in ("/api/v1/register/server-only", "/api/v1/register/split-layout"):
            mode = "server-only" if path.endswith("server-only") else "split-layout"
            self._handle_registration(mode)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Endpoint không tồn tại."})

    def _handle_registration(self, mode: str) -> None:
        # 1. Mô phỏng độ trễ đường truyền WAN (RTT penalty)
        latency_ms = self._get_effective_latency_ms()
        if latency_ms > 0:
            time.sleep(latency_ms / 1000.0)

        # 2. Đọc và kiểm tra kích thước/cú pháp JSON
        payload, body_error = self._read_json_body()
        if body_error is not None:
            status, error_json = body_error
            error_json["mode"] = mode
            error_json["simulated_wan_latency_ms"] = latency_ms
            self._send_json(status, error_json)
            return

        # 3. BẮT BUỘC kiểm tra lại dữ liệu ở Server (Authoritative Re-validation)
        t0 = time.perf_counter()
        result = validate_registration_payload(payload)
        server_validation_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        client_validated_header = self.headers.get("X-Client-Validated", "false").lower() == "true"
        bypass_detected = mode == "split-layout" and not client_validated_header

        if not result.is_valid:
            msg = (
                "Server đã phát hiện và chặn request giả mạo / bypass Client JS!"
                if bypass_detected
                else "Dữ liệu không hợp lệ (bị từ chối tại Server)."
            )
            self._send_json(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                {
                    "ok": False,
                    "mode": mode,
                    "message": msg,
                    "errors": result.errors,
                    "revalidated_on_server": True,
                    "client_bypass_detected": bypass_detected,
                    "simulated_wan_latency_ms": latency_ms,
                    "server_validation_ms": server_validation_ms,
                },
            )
            return

        # 4. Kiểm tra trạng thái toàn cục phía Server (Uniqueness — Client không thể tự kiểm tra)
        created, data_or_conflicts = self.server.user_store.add_user(result.sanitized)
        if not created:
            self._send_json(
                HTTPStatus.CONFLICT,
                {
                    "ok": False,
                    "mode": mode,
                    "message": "Tài khoản hoặc email đã tồn tại trên hệ thống (Server stateful check).",
                    "errors": data_or_conflicts,
                    "revalidated_on_server": True,
                    "client_bypass_detected": bypass_detected,
                    "simulated_wan_latency_ms": latency_ms,
                    "server_validation_ms": server_validation_ms,
                },
            )
            return

        self._send_json(
            HTTPStatus.CREATED,
            {
                "ok": True,
                "mode": mode,
                "message": "Đăng ký tài khoản thành công (đã được Server xác thực authoritative).",
                "user": data_or_conflicts,
                "revalidated_on_server": True,
                "client_bypass_detected": bypass_detected,
                "simulated_wan_latency_ms": latency_ms,
                "server_validation_ms": server_validation_ms,
            },
        )


def create_server(host: str = "127.0.0.1", port: int = 8080, latency_ms: int = 800) -> LabHTTPServer:
    """Tạo thực thể LabHTTPServer (tiện dùng cho CLI, benchmark và unit test)."""
    return LabHTTPServer((host, port), FormValidationHandler, default_latency_ms=latency_ms)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="INT1405 Lab 01 — Client-Server Form-Validation Split Layout Server"
    )
    parser.add_argument("--host", default="127.0.0.1", help="Địa chỉ lắng nghe (mặc định: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Cổng HTTP (mặc định: 8080)")
    parser.add_argument(
        "--latency-ms",
        type=int,
        default=800,
        help="Độ trễ WAN mô phỏng theo mili-giây (mặc định: 800ms)",
    )
    args = parser.parse_args()

    httpd = create_server(host=args.host, port=args.port, latency_ms=args.latency_ms)
    print("=" * 68)
    print("INT1405 Lab 01 — Client-Server Form-Validation Split Layout")
    print(f"Server đang chạy tại : http://{args.host}:{args.port}")
    print(f"Độ trễ WAN mô phỏng  : {httpd.default_latency_ms} ms")
    print("Nhấn Ctrl+C để dừng server.")
    print("=" * 68)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nĐang dừng server...")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
