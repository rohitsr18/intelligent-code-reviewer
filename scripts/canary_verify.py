#!/usr/bin/env python3
"""Staged Rollout & Canary Verification Script for Cloud Run deployments.

Verifies health endpoints, required security response headers, latency p95, and
error-rate thresholds against a canary revision URL before promoting traffic
(10% -> 50% -> 100%). Exits non-zero to trigger automated rollback on failure.
"""

import argparse
import sys
import time
from typing import List, Optional, Tuple
from urllib.parse import urlparse

import httpx

REQUIRED_SECURITY_HEADERS = (
    "x-content-type-options",
    "x-frame-options",
    "content-security-policy",
    "strict-transport-security",
)


def _validate_target_url(raw_url: str) -> str:
    parsed = urlparse(raw_url.strip())
    host = (parsed.hostname or "").lower()
    is_loopback = host in ("localhost", "127.0.0.1", "::1")
    if parsed.scheme.lower() != "https" and not (parsed.scheme.lower() == "http" and is_loopback):
        raise ValueError(
            "Canary target URL must use https:// (http:// permitted only on loopback)."
        )
    return raw_url.strip().rstrip("/")


def run_canary_checks(
    base_url: str,
    *,
    probes: int = 5,
    max_p95_ms: float = 1500.0,
    max_error_rate: float = 0.0,
    bearer_token: Optional[str] = None,
    transport: Optional[httpx.BaseTransport] = None,
) -> Tuple[bool, List[str]]:
    safe_url = _validate_target_url(base_url)
    headers = {"Authorization": f"Bearer {bearer_token}"} if bearer_token else {}
    failures: List[str] = []
    latencies: List[float] = []
    errors = 0

    with httpx.Client(timeout=10.0, follow_redirects=False, transport=transport) as client:
        for idx in range(max(1, probes)):
            t0 = time.perf_counter()
            try:
                resp = client.get(f"{safe_url}/health/ready", headers=headers)
                lat_ms = (time.perf_counter() - t0) * 1000.0
                latencies.append(lat_ms)
                if resp.status_code != 200:
                    errors += 1
                    failures.append(f"Probe {idx + 1}: HTTP {resp.status_code}")
                    continue
                body = resp.json()
                if body.get("status") != "ready":
                    errors += 1
                    failures.append(
                        f"Probe {idx + 1}: status={body.get('status')!r} (expected 'ready')"
                    )
                if idx == 0:
                    lower_hdrs = {k.lower(): v for k, v in resp.headers.items()}
                    for req_hdr in REQUIRED_SECURITY_HEADERS:
                        if req_hdr not in lower_hdrs:
                            failures.append(f"Missing required security header: {req_hdr}")
            except Exception as exc:
                errors += 1
                failures.append(f"Probe {idx + 1}: request error ({type(exc).__name__})")

    error_rate = errors / float(max(1, probes))
    if error_rate > max_error_rate:
        failures.append(f"Error rate {error_rate:.2%} exceeds threshold {max_error_rate:.2%}")

    if latencies:
        ordered = sorted(latencies)
        p95 = ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))]
        if p95 > max_p95_ms:
            failures.append(f"Latency p95 {p95:.1f}ms exceeds threshold {max_p95_ms:.1f}ms")

    return (len(failures) == 0), failures


def main() -> int:
    parser = argparse.ArgumentParser(description="Code Sarathi Canary Rollout Verifier")
    parser.add_argument("--url", required=True, help="Canary revision HTTPS base URL")
    parser.add_argument("--probes", type=int, default=5, help="Number of readiness probes")
    parser.add_argument(
        "--max-p95-ms", type=float, default=1500.0, help="Max allowed p95 latency (ms)"
    )
    parser.add_argument(
        "--max-error-rate", type=float, default=0.0, help="Max allowed error ratio (0.0-1.0)"
    )
    args = parser.parse_args()

    import os

    token = os.environ.get("CANARY_AUTH_TOKEN")
    passed, failures = run_canary_checks(
        args.url,
        probes=args.probes,
        max_p95_ms=args.max_p95_ms,
        max_error_rate=args.max_error_rate,
        bearer_token=token,
    )
    if passed:
        print(f"CANARY PASSED ({args.probes} probes healthy, headers & latency within budget).")
        return 0
    sys.stderr.write(
        "CANARY FAILED — abort promotion / roll back traffic:\n- " + "\n- ".join(failures) + "\n"
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
