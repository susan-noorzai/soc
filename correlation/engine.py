"""Database-backed authentication correlation engine."""

from sqlalchemy.orm import Session

from backend.schemas.security_event import (
    EventType,
    SecurityEvent,
)
from correlation.findings import CorrelationFinding
from correlation.history import EventHistory
from correlation.rules import (
    detect_brute_force,
    detect_password_spraying,
    detect_suspicious_login,
)


class CorrelationEngine:
    """Evaluate historical authentication behavior."""

    def __init__(
        self,
        session: Session,
        *,
        window_seconds: int,
        brute_force_threshold: int,
        spraying_threshold: int,
        suspicious_login_threshold: int,
        brute_force_window_seconds: int | None = None,
        spraying_window_seconds: int | None = None,
        suspicious_login_window_seconds: int | None = None,
    ):
        values = (
            window_seconds,
            brute_force_threshold,
            spraying_threshold,
            suspicious_login_threshold,
        )

        if any(type(value) is not int or value <= 0 for value in values):
            raise ValueError("Correlation settings must be positive integers")

        windows = (
            brute_force_window_seconds,
            spraying_window_seconds,
            suspicious_login_window_seconds,
        )

        if any(
            value is not None and (type(value) is not int or value <= 0)
            for value in windows
        ):
            raise ValueError("Correlation windows must be positive integers")

        self.brute_force_window = brute_force_window_seconds or window_seconds
        self.spraying_window = spraying_window_seconds or window_seconds
        self.suspicious_login_window = suspicious_login_window_seconds or window_seconds

        self.history = EventHistory(session)
        self.window_seconds = window_seconds
        self.brute_force_threshold = brute_force_threshold
        self.spraying_threshold = spraying_threshold
        self.suspicious_login_threshold = suspicious_login_threshold

    def analyze(
        self,
        event: SecurityEvent,
    ) -> list[CorrelationFinding]:
        """Evaluate a persisted security event."""

        if event.source_ip is None:
            return []

        if event.event_type not in {
            EventType.AUTH_FAILURE,
            EventType.AUTH_SUCCESS,
        }:
            return []

        def history_for(window: int):
            return self.history.authentication_failures(
                hostname=event.hostname,
                source_ip=event.source_ip,
                end_time=event.timestamp,
                window_seconds=window,
            )

        findings = []

        if event.event_type == EventType.AUTH_FAILURE:
            brute_force = detect_brute_force(
                event,
                history_for(self.brute_force_window),
                self.brute_force_threshold,
            )

            spraying = detect_password_spraying(
                event,
                history_for(self.spraying_window),
                self.spraying_threshold,
            )

            if brute_force is not None:
                findings.append(brute_force)

            if spraying is not None:
                findings.append(spraying)

        elif event.event_type == EventType.AUTH_SUCCESS:
            suspicious = detect_suspicious_login(
                event,
                history_for(self.suspicious_login_window),
                self.suspicious_login_threshold,
            )

            if suspicious is not None:
                findings.append(suspicious)

        return findings
