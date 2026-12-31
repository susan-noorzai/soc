"""Authorized and cached threat intelligence lookups."""

from datetime import UTC, datetime
from threading import Lock
from time import monotonic

import httpx
from sqlalchemy.orm import Session

from backend.threat_intelligence.config import load_threat_settings
from backend.threat_intelligence.ip_policy import normalize_public_ip
from backend.threat_intelligence.providers import query_provider
from backend.threat_intelligence.schemas import Provider, ReputationResult
from database.repositories.threat_intelligence import read_cache, write_cache

_lock = Lock()
_last_request: dict[str, float] = {}
_day = None
_daily_count: dict[str, int] = {}


class LookupDenied(ValueError):
    """External lookup is not authorized."""


def reserve_request(provider: Provider) -> bool:
    global _day

    with _lock:
        day = datetime.now(UTC).date()

        if day != _day:
            _daily_count.clear()
            _day = day

        now = monotonic()

        if (
            provider in _last_request
            and now - _last_request[provider] < 20
        ):
            return False

        if _daily_count.get(provider, 0) >= 200:
            return False

        _last_request[provider] = now
        _daily_count[provider] = _daily_count.get(provider, 0) + 1

        return True


def lookup_ip(
    db: Session,
    provider: Provider,
    value: str,
) -> ReputationResult:
    ip = normalize_public_ip(value)

    if ip is None:
        raise LookupDenied("IP address is not eligible")

    settings = load_threat_settings()

    if not settings.enabled or ip not in settings.allowed_ips:
        raise LookupDenied("External lookup is not authorized")

    cached = read_cache(db, provider, ip)

    if cached is not None:
        return cached

    key = (
        settings.abuseipdb_key
        if provider == "abuseipdb"
        else settings.virustotal_key
    )

    if not key:
        raise LookupDenied("Provider is not configured")

    if not reserve_request(provider):
        return ReputationResult(
            provider=provider,
            ip=ip,
            status="rate_limited",
        )

    with httpx.Client(
        timeout=httpx.Timeout(5.0, connect=3.0),
        follow_redirects=False,
        trust_env=False,
    ) as client:
        result = query_provider(client, provider, ip, key)

    write_cache(db, result)

    return result
