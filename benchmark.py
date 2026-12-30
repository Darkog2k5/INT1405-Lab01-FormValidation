"""Benchmark & Security Re-Validation Runner for INT1405 Lab 01.

Đo lường độ chênh lệch hiệu năng (Performance Delta - Δt) giữa:
  1. Server-Only Validation (mọi request lỗi đều phải chịu độ trễ WAN RTT)
  2. Client-Server Split Layout (kiểm tra cục bộ tại Client ~0 ms, 0 WAN RTT)
Đồng thời kiểm chứng khả năng chống Bypass Client JS ở phía Server.
"""

from __future__ import annotations

import argparse
import json
import statistics
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from server import create_server
from validation import validate_registration_payload

BASE_DIR = Path(__file__).resolve().parent
SAMPLE_FILE = BASE_DIR / "sample_data" / "test_payloads.json"
RESULT_FILE = BASE_DIR / "sample_data" / "benchmark_results.json"


def _http_post_json(
    url: str,
    payload: dict[str, Any],
    latency_ms: int,
    client_validated: bool,
) -> tuple[int, dict[str, Any], float, int]:
    raw = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=raw,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Simulated-Latency-Ms": str(latency_ms),
            "X-Client-Validated": "true" if client_validated else "false",
        },
    )
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            body = json.loads(resp.read().decode("utf-8"))
            return resp.status, body, elapsed_ms, len(raw)
    except urllib.error.HTTPError as err:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        body = json.loads(err.read().decode("utf-8"))
        return err.code, body, elapsed_ms, len(raw)


def _http_post_empty(url: str) -> None:
    req = urllib.request.Request(url, data=b"", method="POST")
    with urllib.request.urlopen(req, timeout=5):
        pass


def run_benchmark(latency_ms: int = 800) -> dict[str, Any]:
    samples = json.loads(SAMPLE_FILE.read_text(encoding="utf-8"))
    httpd = create_server(host="127.0.0.1", port=0, latency_ms=latency_ms)
    port = httpd.server_address[1]
    base_url = f"http://127.0.0.1:{port}"

    # Tắt log request mặc định trong lúc benchmark để bảng in ra sạch đẹp
    httpd.RequestHandlerClass.log_message = lambda self, fmt, *args: None  # type: ignore[method-assign]

    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    try:
        invalid_server_times: list[float] = []
        invalid_client_times: list[float] = []
        invalid_bytes_server = 0

        valid_server_times: list[float] = []
        valid_split_times: list[float] = []

        # 1. Invalid inputs: Server-Only vs Client-Side Local Check
        for case in samples["invalid_cases"]:
            status, _, elapsed_ms, nbytes = _http_post_json(
                f"{base_url}/api/v1/register/server-only",
                case["payload"],
                latency_ms=latency_ms,
                client_validated=False,
            )
            assert status == 422, f"Expected 422 for invalid case, got {status}"
            invalid_server_times.append(elapsed_ms)
            invalid_bytes_server += nbytes

            t0 = time.perf_counter()
            local_res = validate_registration_payload(case["payload"])
            local_ms = (time.perf_counter() - t0) * 1000.0
            assert not local_res.is_valid
            invalid_client_times.append(local_ms)

        # 2. Valid inputs: Server-Only vs Split Layout
        _http_post_empty(f"{base_url}/api/v1/reset")
        for case in samples["valid_cases"]:
            status, _, elapsed_ms, _ = _http_post_json(
                f"{base_url}/api/v1/register/server-only",
                case["payload"],
                latency_ms=latency_ms,
                client_validated=False,
            )
            assert status == 201, f"Expected 201 for valid case, got {status}"
            valid_server_times.append(elapsed_ms)

        _http_post_empty(f"{base_url}/api/v1/reset")
        for case in samples["valid_cases"]:
            t0 = time.perf_counter()
            local_res = validate_registration_payload(case["payload"])
            local_ms = (time.perf_counter() - t0) * 1000.0
            assert local_res.is_valid
            status, body, net_ms, _ = _http_post_json(
                f"{base_url}/api/v1/register/split-layout",
                case["payload"],
                latency_ms=latency_ms,
                client_validated=True,
            )
            assert status == 201 and body["revalidated_on_server"] is True
            valid_split_times.append(local_ms + net_ms)

        # 3. Security Tampering (Bypass Client JS -> Direct POST to split-layout)
        tamper_results: list[dict[str, Any]] = []
        for case in samples["tampering_cases"]:
            status, body, elapsed_ms, _ = _http_post_json(
                f"{base_url}/api/v1/register/split-layout",
                case["payload"],
                latency_ms=latency_ms,
                client_validated=False,
            )
            tamper_results.append(
                {
                    "case": case["name"],
                    "http_status": status,
                    "blocked_by_server": status == 422,
                    "revalidated_on_server": body.get("revalidated_on_server", False),
                    "client_bypass_detected": body.get("client_bypass_detected", False),
                    "elapsed_ms": round(elapsed_ms, 2),
                }
            )

        avg_invalid_server = statistics.mean(invalid_server_times)
        avg_invalid_client = statistics.mean(invalid_client_times)
        delta_invalid_ms = avg_invalid_server - avg_invalid_client
        reduction_pct = (delta_invalid_ms / avg_invalid_server) * 100.0 if avg_invalid_server else 0.0

        summary = {
            "simulated_wan_latency_ms": latency_ms,
            "invalid_submission": {
                "samples": len(invalid_server_times),
                "server_only_avg_ms": round(avg_invalid_server, 2),
                "client_split_avg_ms": round(avg_invalid_client, 4),
                "performance_delta_ms": round(delta_invalid_ms, 2),
                "latency_reduction_pct": round(reduction_pct, 2),
                "wan_rtts_saved": len(invalid_server_times),
                "wan_bytes_saved": invalid_bytes_server,
            },
            "valid_submission": {
                "samples": len(valid_server_times),
                "server_only_avg_ms": round(statistics.mean(valid_server_times), 2),
                "client_split_avg_ms": round(statistics.mean(valid_split_times), 2),
            },
            "security_tampering": tamper_results,
        }

        RESULT_FILE.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        return summary
    finally:
        httpd.shutdown()
        httpd.server_close()


def print_report(summary: dict[str, Any]) -> None:
    inv = summary["invalid_submission"]
    val = summary["valid_submission"]

    print("=" * 78)
    print("INT1405 LAB 01 — BENCHMARK ĐỘ CHÊNH LỆCH HIỆU NĂNG (LATENCY HIDING)")
    print(f"Độ trễ WAN mô phỏng: {summary['simulated_wan_latency_ms']} ms")
    print("=" * 78)
    print(f"{'Kịch bản':<30} | {'Server-Only':>12} | {'Split Layout':>12} | {'Chênh lệch (Δt)':>15}")
    print("-" * 78)
    print(
        f"{'Dữ liệu LỖI (TB ' + str(inv['samples']) + ' mẫu)':<30} | "
        f"{inv['server_only_avg_ms']:>9.2f} ms | "
        f"{inv['client_split_avg_ms']:>9.4f} ms | "
        f"-{inv['performance_delta_ms']:>7.2f} ms ({inv['latency_reduction_pct']:.2f}%)"
    )
    print(
        f"{'Dữ liệu HỢP LỆ (TB ' + str(val['samples']) + ' mẫu)':<30} | "
        f"{val['server_only_avg_ms']:>9.2f} ms | "
        f"{val['client_split_avg_ms']:>9.2f} ms | "
        f"{'~0 ms (cần 1 RTT)':>15}"
    )
    print("-" * 78)
    print(
        f"Tiết kiệm cho các lượt nhập lỗi: {inv['wan_rtts_saved']} WAN RTTs | "
        f"{inv['wan_bytes_saved']} bytes payload (giảm 100% lưu lượng mạng vô ích)"
    )
    print("\nKIỂM CHỨNG BẢO MẬT (BYPASS CLIENT JS -> SERVER RE-VALIDATION):")
    for item in summary["security_tampering"]:
        status_label = "CHẶN AN TOÀN" if item["blocked_by_server"] else "LỖI BẢO MẬT"
        print(
            f"  - {item['case']}: HTTP {item['http_status']} [{status_label}] "
            f"(revalidated={item['revalidated_on_server']}, bypass_detected={item['client_bypass_detected']})"
        )
    print("=" * 78)
    print(f"Đã lưu kết quả chi tiết vào: {RESULT_FILE.relative_to(BASE_DIR)}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Chạy benchmark cho INT1405 Lab 01")
    parser.add_argument(
        "--latency-ms",
        type=int,
        default=800,
        help="Độ trễ WAN mô phỏng theo mili-giây (mặc định: 800ms)",
    )
    args = parser.parse_args()
    summary = run_benchmark(latency_ms=args.latency_ms)
    print_report(summary)


if __name__ == "__main__":
    main()
