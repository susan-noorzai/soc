"""Historical authentication event queries."""

from datetime import datetime, timedelta
from ipaddress import IPv4Address, IPv6Address

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.schemas.security_event import EventType
from database.models import SecurityEventRecord


class EventHistory:
    """Retrieve historical events for correlation."""

    def __init__(self, session: Session):
        self.session = session

    def authentication_failures(
        self,
        *,
        hostname: str,
        source_ip: str | IPv4Address | IPv6Address,
        end_time: datetime,
        window_seconds: int,
        username: str | None = None,
    ) -> list[SecurityEventRecord]:
        """Retrieve failures within an inclusive time window."""

        if type(window_seconds) is not int or window_seconds <= 0:
            raise ValueError("Time window must be a positive integer")

        if end_time.utcoffset() is None:
            raise ValueError("Timestamp must be timezone-aware")

        start_time = end_time - timedelta(
            seconds=window_seconds
        )

        statement = select(SecurityEventRecord).where(
            SecurityEventRecord.hostname == hostname,
            SecurityEventRecord.source_ip == str(source_ip),
            SecurityEventRecord.event_type
            == EventType.AUTH_FAILURE.value,
            SecurityEventRecord.timestamp >= start_time,
            SecurityEventRecord.timestamp <= end_time,
        )

        if username is not None:
            statement = statement.where(
                SecurityEventRecord.username == username
            )

        statement = statement.order_by(
            SecurityEventRecord.timestamp.asc(),
            SecurityEventRecord.event_id.asc(),
        )

        return list(
            self.session.scalars(statement).all()
        )
