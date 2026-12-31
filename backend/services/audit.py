"""Independent persistent audit storage."""

import logging

from sqlalchemy.exc import SQLAlchemyError

from backend.schemas.security_audit import AuditEvent
from database.connection import SessionLocal
from database.repositories.security_audit import AuditRepository

logger = logging.getLogger(__name__)


def record_audit_event(event: AuditEvent) -> bool:
    """Persist an audit event in its own transaction."""

    try:
        with SessionLocal() as session:
            AuditRepository(session).append(event)
            session.commit()

        return True

    except SQLAlchemyError:
        logger.error("Security audit storage unavailable")
        return False
