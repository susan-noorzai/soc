"""Shared authenticated telemetry transport."""

import time
from uuid import UUID

import httpx

API_URL = "http://127.0.0.1:8000/api/v1/collectors/events"


class SubmissionError(Exception):
    """Collector submission failed without exposing credentials."""

    def __init__(self, status_code=None):
        self.status_code = status_code
        super().__init__("Collector event submission failed")


def submit_event(client, event, key, pause=time.sleep):
    retryable = {429, 500, 502, 503, 504}

    for attempt in range(3):
        status = None
        delay = 2 ** attempt

        try:
            response = client.post(
                API_URL,
                json=event,
                headers={"X-Collector-Key": key},
            )

            status = response.status_code

            if status == 200:
                try:
                    receipt = response.json()

                    if receipt["status"] != "accepted":
                        raise ValueError("Invalid receipt")

                    return UUID(receipt["event_id"])

                except (ValueError, TypeError, KeyError):
                    raise SubmissionError(status) from None

            if status not in retryable:
                raise SubmissionError(status)

            if status == 429:
                try:
                    delay = max(
                        delay,
                        int(response.headers.get("Retry-After", 1)),
                    )
                except ValueError:
                    pass

                if delay > 5:
                    raise SubmissionError(status)

        except httpx.TransportError:
            pass

        if attempt == 2:
            raise SubmissionError(status)

        pause(delay)

    raise SubmissionError()


