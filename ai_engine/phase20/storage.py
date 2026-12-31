from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from database.ml_models import MLAssessmentRecord
from database.models import SecurityEventRecord

MAX_EVENTS = 20000


def read_recent_events(session, hours=24):
    if not 1 <= hours <= 168:
        raise ValueError("Hours must be between 1 and 168")

    now = datetime.now(UTC)

    end = now.replace(
        minute=(now.minute // 5) * 5,
        second=0,
        microsecond=0,
    )

    start = end - timedelta(hours=hours)

    records = list(
        session.scalars(
            select(SecurityEventRecord)
            .where(
                SecurityEventRecord.timestamp >= start,
                SecurityEventRecord.timestamp < end,
            )
            .order_by(
                SecurityEventRecord.timestamp,
                SecurityEventRecord.event_id,
            )
            .limit(MAX_EVENTS + 1)
        )
    )

    if len(records) > MAX_EVENTS:
        raise ValueError("Event limit exceeded. Select a shorter time range.")

    return [
        {
            "hostname": item.hostname,
            "timestamp": item.timestamp,
            "event_type": item.event_type,
            "source_ip": item.source_ip,
            "destination_ip": item.destination_ip,
            "username": item.username,
        }
        for item in records
    ]


def save_assessments(session, assessments):
    for assessment in assessments:
        values = {
            **assessment,
            "evaluated_at": datetime.now(UTC),
        }

        statement = insert(MLAssessmentRecord).values(**values)

        updates = {
            key: getattr(statement.excluded, key)
            for key in values
            if key
            not in {
                "model_id",
                "hostname",
                "window_start",
            }
        }

        statement = statement.on_conflict_do_update(
            index_elements=[
                "model_id",
                "hostname",
                "window_start",
            ],
            set_=updates,
        )

        session.execute(statement)

    session.flush()
    return len(assessments)
