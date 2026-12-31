"""Transactional security event ingestion pipeline."""

import hashlib
import json

from sqlalchemy import text
from sqlalchemy.orm import Session

from alerts.service import AlertService
from backend.schemas.security_event import EventType, SecurityEvent
from backend.services.normalizer import EventNormalizer
from correlation.config import DEFAULT_CORRELATION_CONFIG
from correlation.engine import CorrelationEngine
from database.repositories.security_alerts import AlertRepository
from database.repositories.security_events import SecurityEventRepository
from detection.engine import DetectionEngine


class IngestionService:
    """Coordinate event analysis and persistent alert generation."""

    def __init__(self, session: Session):
        self.session = session
        self.normalizer = EventNormalizer()
        self.detector = DetectionEngine()
        self.events = SecurityEventRepository(session)
        self.alerts = AlertRepository(session)
        self.alert_service = AlertService()

        config = DEFAULT_CORRELATION_CONFIG

        self.correlation = CorrelationEngine(
            session,
            window_seconds=config.brute_force_window_seconds,
            brute_force_threshold=config.brute_force_threshold,
            spraying_threshold=config.password_spray_threshold,
            suspicious_login_threshold=config.suspicious_login_threshold,
            brute_force_window_seconds=config.brute_force_window_seconds,
            spraying_window_seconds=config.password_spray_window_seconds,
            suspicious_login_window_seconds=(config.suspicious_login_window_seconds),
        )

    def _lock_authentication_scope(
        self,
        event: SecurityEvent,
    ) -> None:
        """Serialize concurrent authentication correlation."""
        if event.source_ip is None:
            return

        if event.event_type not in {
            EventType.AUTH_FAILURE,
            EventType.AUTH_SUCCESS,
        }:
            return

        identity = json.dumps(
            [event.hostname, str(event.source_ip)],
            separators=(",", ":"),
        ).encode("utf-8")

        digest = hashlib.sha256(identity).digest()

        lock_id = int.from_bytes(
            digest[:8],
            byteorder="big",
            signed=True,
        )

        self.session.execute(
            text("SELECT pg_advisory_xact_lock(:lock_id)"),
            {"lock_id": lock_id},
        )

    def ingest(self, event: SecurityEvent) -> SecurityEvent:
        """Persist an event and its alerts atomically."""
        try:
            normalized = self.normalizer.normalize(event)
            analyzed = self.detector.analyze(normalized)

            self._lock_authentication_scope(analyzed)

            stored, inserted = self.events.insert_event(analyzed)

            if inserted:
                findings = self.correlation.analyze(stored)

                for finding in findings:
                    alert = self.alert_service.create_alert(finding)
                    self.alerts.save(alert)

            self.session.commit()
            return stored

        except Exception:
            self.session.rollback()
            raise
