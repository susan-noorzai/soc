"""Machine-only collector authentication."""

from threading import Lock
from typing import Annotated

from fastapi import Depends, HTTPException, Request
from fastapi.security import APIKeyHeader
from sqlalchemy.exc import SQLAlchemyError

from backend.core.auth_dependencies import DatabaseSession
from backend.core.collector_security import (
    CollectorCredentialError,
    parse_collector_key,
)
from backend.core.login_rate_limit import LoginRateLimiter
from backend.services.collector_credentials import (
    CollectorCredentialService,
)
from database.collector_models import CollectorCredentialRecord

key_header = APIKeyHeader(
    name="X-Collector-Key",
    auto_error=False,
)

CollectorKey = Annotated[
    str | None,
    Depends(key_header),
]

state_lock = Lock()


def get_current_collector(
    key: CollectorKey,
    db: DatabaseSession,
    request: Request,
) -> CollectorCredentialRecord:
    try:
        identifier = parse_collector_key(key)

        with state_lock:
            if not hasattr(request.app.state, "collector_limiter"):
                request.app.state.collector_limiter = LoginRateLimiter(
                    account_limit=300,
                    ip_limit=1200,
                )

            limiter = request.app.state.collector_limiter

        ip = request.client.host if request.client else "unknown"

        retry = limiter.check(str(identifier), ip)

        if retry is not None:
            raise HTTPException(
                status_code=429,
                detail="Collector rate limit exceeded",
                headers={"Retry-After": str(retry)},
            )

        collector = CollectorCredentialService(db).authenticate(key)

    except CollectorCredentialError:
        raise HTTPException(
            status_code=401,
            detail="Invalid collector credential",
        ) from None

    except SQLAlchemyError:
        raise HTTPException(
            status_code=503,
            detail="Collector authentication unavailable",
        ) from None

    return collector


CurrentCollector = Annotated[
    CollectorCredentialRecord,
    Depends(get_current_collector),
]
