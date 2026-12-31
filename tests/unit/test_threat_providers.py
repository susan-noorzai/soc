"""Threat intelligence provider tests without external requests."""

import httpx
import pytest

from backend.threat_intelligence.providers import query_provider


def test_abuseipdb_lookup():
    def handle(request):
        assert request.headers["Key"] == "test-only-key"
        assert "test-only-key" not in str(request.url)

        return httpx.Response(
            200,
            json={
                "data": {
                    "ipAddress": "8.8.8.8",
                    "abuseConfidenceScore": 85,
                    "totalReports": 10,
                }
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        result = query_provider(
            client, "abuseipdb", "8.8.8.8", "test-only-key"
        )

    assert result.status == "ok"
    assert result.abuse_score == 85
    assert result.total_reports == 10


def test_virustotal_lookup():
    def handle(request):
        assert request.headers["x-apikey"] == "test-only-key"

        return httpx.Response(
            200,
            json={
                "data": {
                    "type": "ip_address",
                    "id": "8.8.8.8",
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 4,
                            "suspicious": 1,
                        }
                    },
                }
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        result = query_provider(
            client, "virustotal", "8.8.8.8", "test-only-key"
        )

    assert result.status == "ok"
    assert result.malicious == 4


@pytest.mark.parametrize(
    "code,status",
    [
        (401, "unavailable"),
        (403, "unavailable"),
        (404, "not_found"),
        (429, "rate_limited"),
        (500, "unavailable"),
    ],
)
def test_provider_errors(code, status):
    def handle(request):
        return httpx.Response(code)

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        result = query_provider(
            client, "abuseipdb", "8.8.8.8", "test-only-key"
        )

    assert result.status == status


def test_invalid_ip_never_submitted():
    def handle(request):
        pytest.fail("Private IP must not be submitted")

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        with pytest.raises(ValueError):
            query_provider(
                client, "abuseipdb", "127.0.0.1", "test-only-key"
            )


def test_malformed_response():
    def handle(request):
        return httpx.Response(200, json={"unexpected": True})

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        result = query_provider(
            client, "abuseipdb", "8.8.8.8", "test-only-key"
        )

    assert result.status == "unavailable"
