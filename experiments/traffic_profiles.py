"""
Synthetic traffic-profile generator for the extended experiments (Tables 5-15
in the chapter). All profiles are built as detector.logger.RequestLog lists
and fed through the SAME MLAnomalyDetector._features() used in production —
this is deliberate: an earlier version of this codebase computed features
by hand in the experiment scripts, which meant the paper's numbers could
silently drift from what the shipped detector actually computes. Reusing the
production function guarantees the two never diverge.

random.seed / np.random.seed are set by the caller (run_all.py) for
end-to-end reproducibility (random_state=42 throughout, per Section 3.1).
"""
from __future__ import annotations

import random
from dataclasses import replace

from detector.logger import RequestLog

ATTACKER_IPS = {
    "bola_bfla": "185.220.101.45",     # Tor exit node
    "brute_force": "45.142.212.100",   # botnet
    "mass_assignment": "91.108.4.200", # single escalation
}

LEGIT_IP_POOL = [f"192.168.1.{i}" for i in range(10, 18)] + [f"10.0.0.{i}" for i in range(21, 25)]


def _spread_timestamps(n: int, span_seconds: float, base_ts: float) -> list[float]:
    if n <= 1:
        return [base_ts]
    # Jittered even spread — small timing noise so repeated runs of the same
    # scenario aren't bit-identical (mirrors real network jitter; this is
    # what gives Table 7's SD across 10 runs a non-zero value instead of 0).
    step = span_seconds / (n - 1)
    return sorted(base_ts + i * step + random.uniform(-step * 0.35, step * 0.35) for i in range(n))


def legit_profile(ip: str, kind: str, base_ts: float = 0.0, span_seconds: float = 60.0) -> list[RequestLog]:
    """kind in {'mobile', 'web', 'api', 'admin'} — rpm ranges from Section 5.5 / 3.1."""
    rpm_ranges = {"mobile": (20, 60), "web": (60, 150), "api": (150, 300)}
    logs: list[RequestLog] = []

    if kind == "admin":
        # Legitimate admin: periodic access to admin endpoints, always role=admin.
        n = random.randint(3, 6)
        ts = _spread_timestamps(n, span_seconds, base_ts)
        for t in ts:
            logs.append(RequestLog(t, ip, "GET", "/api/admin/users", 200, "13", 12.0, role="admin"))
        return logs

    rpm = random.uniform(*rpm_ranges[kind])
    n = max(1, round(rpm * span_seconds / 60))
    ts = _spread_timestamps(n, span_seconds, base_ts)
    own_account_ids = random.sample(range(1, 25), k=min(2, 24))
    for t in ts:
        acc_id = random.choice(own_account_ids)
        logs.append(RequestLog(t, ip, "GET", f"/api/accounts/{acc_id}", 200, str(random.randint(1, 12)), 15.0, role="user"))
    return logs


def bola_attack_profile(ip: str, slow: bool, base_ts: float = 0.0) -> list[RequestLog]:
    """Standard BOLA: 6 IDs in ~0.5s. Slow BOLA: same 6 IDs spread over 60s (rpm=7.2, Table 9)."""
    span = 60.0 if slow else (6 / (700.0 / 60.0))  # rpm=700 -> ~0.51s for 6 reqs
    ts = _spread_timestamps(6, span, base_ts)
    return [
        RequestLog(t, ip, "GET", f"/api/accounts/{i+1}", 200, "1", 10.0, role="user")
        for i, t in enumerate(ts)
    ]


def brute_force_profile(ip: str, attempts: int, base_ts: float = 0.0) -> list[RequestLog]:
    ts = _spread_timestamps(attempts, attempts * 0.02, base_ts)
    logs = [
        RequestLog(t, ip, "POST", "/api/auth/login", 401, None, 8.0, role=None)
        for t in ts[:-1]
    ]
    logs.append(RequestLog(ts[-1], ip, "POST", "/api/auth/login", 200, "13", 8.0, role="admin"))
    return logs


def bfla_attack_profile(ip: str, base_ts: float = 0.0) -> list[RequestLog]:
    ts = _spread_timestamps(2, 0.3, base_ts)
    paths = ["/api/admin/users", "/api/admin/transactions"]
    return [
        RequestLog(t, ip, "GET", p, 200, "1", 11.0, role="user")
        for t, p in zip(ts, paths)
    ]


def mass_assignment_profile(ip: str, base_ts: float = 0.0) -> list[RequestLog]:
    # A single PUT — the actual privilege-escalation signal lives in a
    # SecurityEvent (app-level), not in request metadata. This profile is
    # intentionally feature-poor: that's the point being demonstrated in
    # Section 3.5.1 / Table 7 (ML label flips depending on repetition).
    return [RequestLog(base_ts, ip, "PUT", "/api/users/profile", 200, "1", 9.0, role="user")]


def resource_consumption_profile(ip: str, base_ts: float = 0.0) -> list[RequestLog]:
    ts = _spread_timestamps(50, 50 / (5100.0 / 60.0), base_ts)
    return [
        RequestLog(t, ip, "GET", "/api/users/me/accounts", 200, "1", 6.0, role="user")
        for t in ts
    ]


# ── False-positive scenarios (Table 14 / Section 6.6) ──────────────────────

def fp_admin_bulk_audit(ip: str, base_ts: float = 0.0) -> list[RequestLog]:
    ts = _spread_timestamps(20, 20 / (60.0 / 60.0) * 3, base_ts)  # ~20 req in a burst
    return [RequestLog(t, ip, "GET", "/api/admin/users", 200, "13", 10.0, role="admin") for t in ts]


def fp_qa_automation(ip: str, base_ts: float = 0.0) -> list[RequestLog]:
    ts = _spread_timestamps(80, 20.0, base_ts)
    return [
        RequestLog(t, ip, "GET", f"/api/accounts/{(i % 24) + 1}", 200, "1", 4.0, role="user")
        for i, t in enumerate(ts)
    ]


def fp_api_integration(ip: str, base_ts: float = 0.0) -> list[RequestLog]:
    n = 200
    ts = _spread_timestamps(n, n / (200.0 / 60.0), base_ts)
    return [
        RequestLog(t, ip, "GET", "/api/users/me/accounts", 200, "1", 5.0, role="user")
        for t in ts
    ]


def fp_mobile_unstable(ip: str, base_ts: float = 0.0) -> list[RequestLog]:
    ts = _spread_timestamps(15, 30.0, base_ts)
    return [
        RequestLog(t, ip, "GET", f"/api/accounts/{(i % 2) + 1}", 404, "1", 20.0, role="user")
        for i, t in enumerate(ts)
    ]
