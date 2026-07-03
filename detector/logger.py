"""Shared in-memory log store — written by the API middleware, read by detectors."""
import threading
import time
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class RequestLog:
    timestamp: float
    ip: str
    method: str
    path: str
    status_code: int
    user_id: Optional[str]
    response_time_ms: float
    # Role decoded from the JWT at log time. Required so the rule engine can
    # distinguish "admin legitimately hitting /admin/*" from "non-admin
    # reached /admin/* via BFLA" — without this the BFLA rule cannot do what
    # Section 3.4.2 of the chapter says it does (see commit message).
    role: Optional[str] = None


@dataclass
class SecurityEvent:
    timestamp: float
    event_type: str
    ip: str
    user_id: Optional[str]
    details: dict


class LogStore:
    def __init__(self):
        self._requests: list[RequestLog] = []
        self._events: list[SecurityEvent] = []
        self._lock = threading.Lock()

    def add_request(self, log: RequestLog):
        with self._lock:
            self._requests.append(log)

    def add_security_event(self, event: SecurityEvent):
        with self._lock:
            self._events.append(event)

    def get_recent_requests(self, seconds: float = 60) -> list[RequestLog]:
        cutoff = time.time() - seconds
        with self._lock:
            return [r for r in self._requests if r.timestamp > cutoff]

    def get_recent_events(self, seconds: float = 60) -> list[SecurityEvent]:
        cutoff = time.time() - seconds
        with self._lock:
            return [e for e in self._events if e.timestamp > cutoff]

    def get_all_requests(self) -> list[RequestLog]:
        with self._lock:
            return list(self._requests)

    def clear(self):
        with self._lock:
            self._requests.clear()
            self._events.clear()


LOG_STORE = LogStore()
