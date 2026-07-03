"""
Rule-based detection engine for OWASP API Security Top 10.
Each rule maps to one OWASP category and produces a structured Alert.
"""
import re
from collections import defaultdict
from dataclasses import dataclass

from detector.logger import LOG_STORE, RequestLog, SecurityEvent


@dataclass
class Alert:
    severity: str        # CRITICAL | HIGH | MEDIUM | LOW
    attack_type: str
    description: str
    evidence: dict
    recommendation: str


class RuleEngine:

    def analyze(self, window_seconds: float = 60) -> list[Alert]:
        logs   = LOG_STORE.get_recent_requests(window_seconds)
        events = LOG_STORE.get_recent_events(window_seconds)
        alerts: list[Alert] = []

        if logs:
            alerts += self._detect_bola(logs)
            alerts += self._detect_brute_force(logs)
            alerts += self._detect_bfla(logs)
        if events:
            alerts += self._detect_mass_assignment(events)

        return alerts

    # ── API1: BOLA ───────────────────────────────────────────────────────────

    def _detect_bola(self, logs: list[RequestLog]) -> list[Alert]:
        alerts: list[Alert] = []
        ip_ids: dict[str, list[int]] = defaultdict(list)

        for log in logs:
            m = re.match(r"/api/accounts/(\d+)", log.path)
            if m and log.status_code == 200:
                ip_ids[log.ip].append(int(m.group(1)))

        for ip, ids in ip_ids.items():
            unique = sorted(set(ids))
            if len(unique) < 3:
                continue
            gaps = [unique[i + 1] - unique[i] for i in range(len(unique) - 1)]
            avg_gap = sum(gaps) / len(gaps)
            if avg_gap <= 2:
                alerts.append(Alert(
                    severity="CRITICAL",
                    attack_type="API1:2023 — Broken Object Level Authorization (BOLA/IDOR)",
                    description=(
                        f"IP {ip} accessed {len(unique)} accounts with sequential IDs "
                        f"(avg gap {avg_gap:.1f})"
                    ),
                    evidence={
                        "ip": ip,
                        "account_ids": unique,
                        "total_requests": len(ids),
                        "pattern": "sequential_enumeration",
                    },
                    recommendation=(
                        "Verify resource ownership on every request: "
                        "`if account.owner_id != current_user.id: raise 403`"
                    ),
                ))
        return alerts

    # ── API2: Brute Force ────────────────────────────────────────────────────

    def _detect_brute_force(self, logs: list[RequestLog]) -> list[Alert]:
        alerts: list[Alert] = []
        ip_results: dict[str, list[int]] = defaultdict(list)

        for log in logs:
            if log.path == "/api/auth/login" and log.method == "POST":
                ip_results[log.ip].append(log.status_code)

        for ip, statuses in ip_results.items():
            failures = sum(1 for s in statuses if s == 401)
            if failures >= 5:
                alerts.append(Alert(
                    severity="HIGH",
                    attack_type="API2:2023 — Broken Authentication (Brute Force)",
                    description=f"IP {ip} made {failures} failed login attempts",
                    evidence={
                        "ip": ip,
                        "failed_attempts": failures,
                        "total_attempts": len(statuses),
                    },
                    recommendation=(
                        "Add rate limiting (≤5 attempts/min), progressive delays, "
                        "account lockout after 10 failures, and CAPTCHA"
                    ),
                ))
        return alerts

    # ── API5: BFLA ───────────────────────────────────────────────────────────

    def _detect_bfla(self, logs: list[RequestLog]) -> list[Alert]:
        """
        API5 — BFLA fires only for successful /admin/* hits from a caller
        whose JWT role is NOT "admin". This matches the rule as specified in
        the chapter (Section 3.4.2): "any HTTP 200 on /admin/* from a user
        without the admin role". Before this fix the rule ignored role
        entirely and fired on every /admin/* 200 — including the legitimate
        admin's own traffic — which silently contradicted the "Rules FP=0"
        claim in Table 8 for exactly the admin-bulk-audit scenario used in
        the false-positive analysis (Section 3.5.8 / Table 12).
        """
        alerts: list[Alert] = []
        ip_endpoints: dict[str, list[str]] = defaultdict(list)

        for log in logs:
            if "/admin/" in log.path and log.status_code == 200 and log.role != "admin":
                ip_endpoints[log.ip].append(log.path)

        for ip, paths in ip_endpoints.items():
            alerts.append(Alert(
                severity="CRITICAL",
                attack_type="API5:2023 — Broken Function Level Authorization (BFLA)",
                description=(
                    f"IP {ip} successfully reached {len(set(paths))} admin endpoint(s) "
                    "without admin role"
                ),
                evidence={
                    "ip": ip,
                    "endpoints": list(set(paths)),
                    "hit_count": len(paths),
                },
                recommendation=(
                    "Enforce role-based access control at every admin route: "
                    "`if user.role != 'admin': raise 403`"
                ),
            ))
        return alerts

    # ── API3: Mass Assignment ────────────────────────────────────────────────

    def _detect_mass_assignment(self, events: list[SecurityEvent]) -> list[Alert]:
        alerts: list[Alert] = []
        for ev in events:
            if ev.event_type == "mass_assignment_attempt":
                alerts.append(Alert(
                    severity="HIGH",
                    attack_type="API3:2023 — Broken Object Property Level Authorization (Mass Assignment)",
                    description=(
                        f"IP {ev.ip} attempted to set privileged fields: "
                        f"{ev.details.get('attempted_fields')}"
                    ),
                    evidence={
                        "ip": ev.ip,
                        "user_id": ev.user_id,
                        "sensitive_fields": ev.details.get("attempted_fields"),
                        "full_payload": ev.details.get("payload"),
                    },
                    recommendation=(
                        "Whitelist allowed update fields explicitly — "
                        "never bind raw request bodies directly to model objects"
                    ),
                ))
        return alerts
