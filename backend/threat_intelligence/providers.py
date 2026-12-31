"""Read-only IP reputation provider adapters."""

import httpx

from backend.threat_intelligence.ip_policy import normalize_public_ip
from backend.threat_intelligence.schemas import Provider, ReputationResult

ABUSE_URL = "https://api.abuseipdb.com/api/v2/check"

VT_URL = "https://www.virustotal.com/api/v3/ip_addresses"


def query_provider(
    client: httpx.Client,
    provider: Provider,
    ip: str,
    api_key: str,
) -> ReputationResult:
    address = normalize_public_ip(ip)

    if address is None:
        raise ValueError("Ineligible IP address")

    if not api_key:
        raise ValueError("Provider credential missing")

    def result(status, **values):
        return ReputationResult(
            provider=provider,
            ip=address,
            status=status,
            **values,
        )

    try:
        if provider == "abuseipdb":
            response = client.get(
                ABUSE_URL,
                headers={
                    "Key": api_key,
                    "Accept": "application/json",
                },
                params={
                    "ipAddress": address,
                    "maxAgeInDays": 30,
                },
                follow_redirects=False,
            )

        elif provider == "virustotal":
            response = client.get(
                f"{VT_URL}/{address}",
                headers={
                    "x-apikey": api_key,
                    "Accept": "application/json",
                },
                follow_redirects=False,
            )

        else:
            raise ValueError("Unsupported provider")

        if response.status_code == 429:
            return result("rate_limited")

        if response.status_code == 404:
            return result("not_found")

        if response.status_code != 200:
            return result("unavailable")

        data = response.json()["data"]

        if provider == "abuseipdb":
            if normalize_public_ip(data["ipAddress"]) != address:
                return result("unavailable")

            return result(
                "ok",
                abuse_score=data["abuseConfidenceScore"],
                total_reports=data["totalReports"],
            )

        if (
            data["type"] != "ip_address"
            or normalize_public_ip(data["id"]) != address
        ):
            return result("unavailable")

        stats = data["attributes"]["last_analysis_stats"]

        return result(
            "ok",
            malicious=stats["malicious"],
            suspicious=stats["suspicious"],
        )

    except (httpx.HTTPError, ValueError, TypeError, KeyError):
        return result("unavailable")
