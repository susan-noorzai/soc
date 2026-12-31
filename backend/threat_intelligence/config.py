"""Opt-in external threat intelligence configuration."""

import os
from dataclasses import dataclass, field

from backend.threat_intelligence.ip_policy import normalize_public_ip


@dataclass(frozen=True)
class ThreatSettings:
    enabled: bool
    allowed_ips: frozenset[str]

    abuseipdb_key: str = field(repr=False)
    virustotal_key: str = field(repr=False)


def load_threat_settings() -> ThreatSettings:
    allowed = set()

    raw = os.getenv("SENTINELSOC_THREAT_ALLOWED_IPS", "")

    for value in raw.split(","):
        if not value.strip():
            continue

        address = normalize_public_ip(value)

        if address is None:
            raise ValueError("Invalid threat intelligence allowlist")

        allowed.add(address)

    return ThreatSettings(
        enabled=(
            os.getenv("SENTINELSOC_THREAT_LOOKUP_ENABLED") == "1"
        ),
        allowed_ips=frozenset(allowed),
        abuseipdb_key=os.getenv("ABUSEIPDB_API_KEY", "").strip(),
        virustotal_key=os.getenv("VIRUSTOTAL_API_KEY", "").strip(),
    )
