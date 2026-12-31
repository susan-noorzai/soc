"""Verify security event persistence across PostgreSQL restarts."""

import subprocess
import time
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import delete

from backend.main import app
from database.connection import SessionLocal, engine
from database.repositories.security_events import SecurityEventRecord


def wait_for_database(timeout=60):
    """Wait until the PostgreSQL container becomes healthy."""
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        result = subprocess.run(
            [
                "docker",
                "inspect",
                "--format",
                "{{.State.Health.Status}}",
                "sentinelsoc-postgres",
            ],
            capture_output=True,
            text=True,
            check=True,
        )

        if result.stdout.strip() == "healthy":
            return

        time.sleep(2)

    raise RuntimeError("PostgreSQL did not become healthy")


def main():
    event_id = uuid4()

    payload = {
        "event_id": str(event_id),
        "source": "linux-auth",
        "hostname": "persistence-verification",
        "event_type": "auth_failure",
        "source_ip": "192.0.2.100",
        "username": "verification-user",
        "message": "Synthetic database persistence test",
    }

    try:
        with TestClient(app) as client:
            response = client.post(
                "/api/v1/events",
                json=payload,
            )
            response.raise_for_status()
            original = response.json()

            print("PASS: Security event stored")
            print(f"Event ID: {event_id}")

        engine.dispose()

        print("Restarting PostgreSQL container...")

        subprocess.run(
            ["docker", "restart", "sentinelsoc-postgres"],
            check=True,
        )

        wait_for_database()
        engine.dispose()

        print("PASS: PostgreSQL restarted and healthy")

        with TestClient(app) as client:
            response = client.get(f"/api/v1/events/{event_id}")
            response.raise_for_status()
            recovered = response.json()

        assert recovered == original

        print("PASS: Security event recovered")
        print("PASS: Stored event contents preserved")
        print("PASS: Database persistence verified")

    finally:
        engine.dispose()

        with SessionLocal() as session:
            session.execute(
                delete(SecurityEventRecord).where(
                    SecurityEventRecord.event_id == event_id
                )
            )
            session.commit()

        print("PASS: Synthetic test record removed")


if __name__ == "__main__":
    main()
