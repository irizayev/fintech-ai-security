"""
ML-based anomaly detector using Isolation Forest.

Features extracted per source IP over a time window:
  0  requests_per_minute      — overall traffic volume
  1  failed_auth_rate         — fraction of login attempts that failed
  2  unique_endpoints         — breadth of API surface touched
  3  admin_endpoint_hits      — accesses to /api/admin/*
  4  error_rate               — fraction of 4xx/5xx responses
  5  sequential_id_score      — how sequential resource IDs are (BOLA signal)
"""
import re
from collections import defaultdict

import numpy as np
from sklearn.ensemble import IsolationForest

from detector.logger import LOG_STORE, RequestLog


class MLAnomalyDetector:
    def __init__(self):
        self._model = IsolationForest(
            contamination=0.15,
            n_estimators=100,
            random_state=42,
        )
        self._trained = False

    # ── Feature extraction ───────────────────────────────────────────────────

    def _features(self, logs: list[RequestLog], ip: str) -> np.ndarray:
        ip_logs = [l for l in logs if l.ip == ip]
        if not ip_logs:
            return np.zeros(6)

        span_min = max(
            (max(l.timestamp for l in ip_logs) - min(l.timestamp for l in ip_logs)) / 60,
            0.01,
        )

        # 0: requests per minute
        rpm = len(ip_logs) / span_min

        # 1: failed auth rate
        login_logs = [l for l in ip_logs if l.path == "/api/auth/login"]
        failed = sum(1 for l in login_logs if l.status_code == 401)
        failed_auth_rate = failed / max(len(login_logs), 1)

        # 2: unique endpoints touched
        unique_eps = len(set(l.path for l in ip_logs))

        # 3: admin endpoint hits
        admin_hits = sum(1 for l in ip_logs if "/admin/" in l.path)

        # 4: error rate
        errors = sum(1 for l in ip_logs if l.status_code >= 400)
        error_rate = errors / len(ip_logs)

        # 5: sequential ID enumeration score
        account_ids: list[int] = []
        for l in ip_logs:
            m = re.match(r"/api/accounts/(\d+)", l.path)
            if m:
                account_ids.append(int(m.group(1)))

        seq_score = 0.0
        if len(account_ids) >= 3:
            s = sorted(account_ids)
            gaps = [s[i + 1] - s[i] for i in range(len(s) - 1)]
            avg_gap = sum(gaps) / len(gaps) if gaps else 1
            seq_score = len(account_ids) / (avg_gap + 0.1)

        return np.array([rpm, failed_auth_rate, unique_eps, admin_hits, error_rate, seq_score])

    # ── Training & inference ─────────────────────────────────────────────────

    def train(self, logs: list[RequestLog]):
        ips = list(set(l.ip for l in logs))
        if len(ips) < 2:
            return
        X = np.array([self._features(logs, ip) for ip in ips])
        self._model.fit(X)
        self._trained = True

    def detect(self, logs: list[RequestLog]) -> list[dict]:
        """Returns anomalous IPs sorted by anomaly score (most anomalous first)."""
        if not self._trained:
            return []

        ips = list(set(l.ip for l in logs))
        results = []

        for ip in ips:
            feat = self._features(logs, ip).reshape(1, -1)
            score = float(self._model.score_samples(feat)[0])
            label = int(self._model.predict(feat)[0])
            if label == -1:
                f = self._features(logs, ip)
                results.append({
                    "ip": ip,
                    "anomaly_score": score,
                    "features": {
                        "requests_per_min":    round(float(f[0]), 2),
                        "failed_auth_rate":    round(float(f[1]), 2),
                        "unique_endpoints":    int(f[2]),
                        "admin_hits":          int(f[3]),
                        "error_rate":          round(float(f[4]), 2),
                        "sequential_id_score": round(float(f[5]), 2),
                    },
                })

        return sorted(results, key=lambda x: x["anomaly_score"])
