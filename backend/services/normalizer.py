"""Security event normalization service."""

from datetime import timezone

from backend.schemas.security_event import SecurityEvent


class EventNormalizer:
    """Standardize and validate incoming security events."""

    def normalize(self, event: SecurityEvent) -> SecurityEvent:
        timestamp = event.timestamp

        if timestamp.utcoffset() is None:
            raise ValueError("Timestamp must include a timezone")

        data = event.model_dump()

        data.update(
            {
                "timestamp": timestamp.astimezone(timezone.utc),
                "source": event.source.strip().lower(),
                "hostname": event.hostname.strip().lower(),
                "message": event.message.strip(),
            }
        )

        return SecurityEvent.model_validate(data)
