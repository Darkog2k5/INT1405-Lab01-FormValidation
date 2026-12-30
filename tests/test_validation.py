"""Unit & integration tests for INT1405 Lab 01 (Python stdlib unittest)."""

from __future__ import annotations

import json
import threading
import time
import unittest
import urllib.error
import urllib.request
from typing import Any

from server import create_server
from validation import MAX_PAYLOAD_BYTES, validate_registration_payload


def make_valid_payload(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "username": "kiet_n23dccn034",
        "email": "n23dccn034@student.ptithcm.edu.vn",
        "password": "Password123",
        "confirm_password": "Password123",
        "age": "21",
        "phone": "0912345678",
    }
    data.update(overrides)
    return data


class TestValidationRules(unittest.TestCase):
    """Kiểm thử tầng kiểm tra cú pháp & bảo mật trong validation.py."""

    def test_valid_payload_passes_and_sanitizes(self) -> None:
        res = validate_registration_payload(
            make_valid_payload(
                username="  kiet_01 ",
                email="  KIET@Student.PTITHCM.edu.vn ",
                phone="0912-345-678",
            )
        )
        self.assertTrue(res.is_valid)
        self.assertEqual(res.errors, {})
        self.assertEqual(res.sanitized["username"], "kiet_01")
        self.assertEqual(res.sanitized["email"], "kiet@student.ptithcm.edu.vn")
        self.assertEqual(res.sanitized["age"], 21)
        self.assertEqual(res.sanitized["phone"], "0912345678")

    def test_invalid_fields_report_exact_errors(self) -> None:
        res = validate_registration_payload(
            make_valid_payload(
                username="a!",
                email="not-an-email",
                password="weak",
                confirm_password="other",
                age="12",
                phone="123",
            )
        )
        self.assertFalse(res.is_valid)
        for field in ("username", "email", "password", "confirm_password", "age", "phone"):
            self.assertIn(field, res.errors)

    def test_rejects_control_characters_and_wrong_types(self) -> None:
        res = validate_registration_payload(
            make_valid_payload(
                username="user\x00name",
                age=True,
                phone=["0912345678"],
            )
        )
        self.assertFalse(res.is_valid)
        self.assertIn("username", res.errors)
        self.assertIn("age", res.errors)
        self.assertIn("phone", res.errors)

    def test_rejects_non_dict_payload(self) -> None:
        res = validate_registration_payload(["not", "a", "dict"])
        self.assertFalse(res.is_valid)
        self.assertIn("payload", res.errors)


class TestServerIntegration(unittest.TestCase):
    """Kiểm thử tích hợp HTTP Server, độ trễ WAN, trùng lặp và Bypass JS."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = create_server(host="127.0.0.1", port=0, latency_ms=100)
        cls.httpd.RequestHandlerClass.log_message = lambda self, fmt, *args: None  # type: ignore[method-assign]
        cls.port = cls.httpd.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self) -> None:
        req = urllib.request.Request(f"{self.base_url}/api/v1/reset", data=b"", method="POST")
        with urllib.request.urlopen(req, timeout=5):
            pass

    def _post(
        self,
        path: str,
        raw_body: bytes,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any], float]:
        hdrs = {"Content-Type": "application/json"}
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(f"{self.base_url}{path}", data=raw_body, method="POST", headers=hdrs)
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                return resp.status, json.loads(resp.read().decode("utf-8")), elapsed_ms
        except urllib.error.HTTPError as err:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return err.code, json.loads(err.read().decode("utf-8")), elapsed_ms

    def test_server_only_incurs_wan_latency_on_invalid_input(self) -> None:
        bad = json.dumps(make_valid_payload(email="bad")).encode("utf-8")
        status, body, elapsed_ms = self._post(
            "/api/v1/register/server-only",
            bad,
            headers={"X-Simulated-Latency-Ms": "120"},
        )
        self.assertEqual(status, 422)
        self.assertFalse(body["ok"])
        self.assertGreaterEqual(elapsed_ms, 100.0)

    def test_split_layout_blocks_tampered_bypass_js_request(self) -> None:
        tampered = json.dumps(make_valid_payload(username="admin' OR 1=1", age="-1")).encode("utf-8")
        status, body, _ = self._post(
            "/api/v1/register/split-layout",
            tampered,
            headers={"X-Simulated-Latency-Ms": "0", "X-Client-Validated": "false"},
        )
        self.assertEqual(status, 422)
        self.assertTrue(body["revalidated_on_server"])
        self.assertTrue(body["client_bypass_detected"])
        self.assertIn("username", body["errors"])
        self.assertIn("age", body["errors"])

    def test_valid_registration_and_duplicate_conflict(self) -> None:
        good = json.dumps(make_valid_payload()).encode("utf-8")
        status1, body1, _ = self._post(
            "/api/v1/register/split-layout",
            good,
            headers={"X-Simulated-Latency-Ms": "0", "X-Client-Validated": "true"},
        )
        self.assertEqual(status1, 201)
        self.assertTrue(body1["ok"])
        self.assertTrue(body1["revalidated_on_server"])

        # Gửi lại đúng tài khoản đó -> Server stateful check trả về 409 Conflict
        status2, body2, _ = self._post(
            "/api/v1/register/split-layout",
            good,
            headers={"X-Simulated-Latency-Ms": "0", "X-Client-Validated": "true"},
        )
        self.assertEqual(status2, 409)
        self.assertFalse(body2["ok"])
        self.assertIn("username", body2["errors"])

    def test_rejects_malformed_json_and_oversized_payload(self) -> None:
        status_bad, _, _ = self._post(
            "/api/v1/register/split-layout",
            b"{invalid json",
            headers={"X-Simulated-Latency-Ms": "0"},
        )
        self.assertEqual(status_bad, 400)

        oversized = b"{" + (b"a" * (MAX_PAYLOAD_BYTES + 100)) + b"}"
        status_big, _, _ = self._post(
            "/api/v1/register/split-layout",
            oversized,
            headers={"X-Simulated-Latency-Ms": "0"},
        )
        self.assertEqual(status_big, 413)


if __name__ == "__main__":
    unittest.main()
