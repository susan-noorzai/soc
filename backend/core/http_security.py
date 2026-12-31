"""Secure HTTP responses and validation errors."""

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

SAFE_FIELDS = frozenset(
    """
    body query path header cookie field
    username email password role is_active
    current_password new_password administrator_password
    user_id actor assignee content reason
    event_id alert_id timestamp
    source hostname event_type severity
    source_ip destination_ip message
    risk_score mitre_techniques detection_evidence
    status limit offset
    technique_id name tactic url
    """.split()
)


async def safe_validation_error(
    request: Request,
    error: RequestValidationError,
):
    """Return validation metadata without submitted values."""

    details = []

    for item in error.errors()[:50]:
        location = [
            part
            if isinstance(part, int) or part in SAFE_FIELDS
            else "field"
            for part in item["loc"]
        ]

        details.append(
            {
                "type": item["type"],
                "loc": location,
                "msg": "Invalid request value",
            }
        )

    return JSONResponse(
        status_code=422,
        content={"detail": details},
        headers={"Cache-Control": "no-store"},
    )


def install_http_security(app: FastAPI) -> None:
    """Register application-wide HTTP security controls."""

    app.add_exception_handler(
        RequestValidationError,
        safe_validation_error,
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)

        response.headers["X-Content-Type-Options"] = "nosniff"

        if request.url.path.startswith("/api/v1/"):
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"

        return response
