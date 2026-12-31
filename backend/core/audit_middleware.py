"""Automatic platform security auditing."""

from ipaddress import ip_address
from uuid import UUID, uuid4

from fastapi import FastAPI, Request
from starlette.concurrency import run_in_threadpool

from backend.schemas.security_audit import AuditEvent
from backend.services.audit import record_audit_event


def safe_client_ip(request: Request):
    if request.client is None:
        return None

    try:
        return ip_address(request.client.host)
    except ValueError:
        return None


def identify_operation(request: Request):
    path = request.url.path
    method = request.method

    if method == "GET" and path == "/api/v1/audit":
        return "audit_read", None

    operations = {
        "/api/v1/auth/login": "login",
        "/api/v1/auth/logout": "logout",
        "/api/v1/auth/password/change": "password_change",
        "/api/v1/users": "user_create",
    }

    if method == "POST" and path in operations:
        return operations[path], None

    parts = path.strip("/").split("/")

    if len(parts) < 4 or parts[:3] != ["api", "v1", "users"]:
        return None, None

    try:
        target = UUID(parts[3])
    except ValueError:
        target = None

    if method == "POST" and parts[4:] == ["password", "reset"]:
        return "password_reset", target

    if method == "PATCH" and parts[4:] == ["role"]:
        return "user_role_change", target

    if method == "PATCH" and parts[4:] == ["status"]:
        return "user_status_change", target

    return None, None


def classify_outcome(action, status):
    if 200 <= status < 300:
        return "success", None

    if status == 401:
        reason = (
            "invalid_credentials"
            if action == "login"
            else "invalid_session"
        )
        return "failure", reason

    classifications = {
        403: ("denied", None),
        404: ("failure", "user_not_found"),
        409: ("denied", "policy_conflict"),
        422: ("denied", "invalid_request"),
        429: ("denied", "rate_limited"),
        503: ("failure", "storage_unavailable"),
    }

    return classifications.get(
        status,
        ("failure", None),
    )


def install_login_audit(app: FastAPI) -> None:
    @app.middleware("http")
    async def security_audit(request: Request, call_next):
        action, target = identify_operation(request)

        if action is None:
            return await call_next(request)

        request_id = uuid4()

        response = await call_next(request)

        if 300 <= response.status_code < 400:
            return response

        actor = getattr(
            request.state, "audit_actor_id", None
        )

        if action in {"login", "user_create"}:
            target = getattr(
                request.state, "audit_target_user_id", None
            )

        elif action in {"logout", "password_change"}:
            target = actor

        outcome, reason = classify_outcome(
            action,
            response.status_code,
        )

        event = AuditEvent(
            request_id=request_id,
            action=action,
            outcome=outcome,
            reason_code=reason,
            actor_id=actor,
            target_user_id=target,
            source_ip=safe_client_ip(request),
        )

        await run_in_threadpool(record_audit_event, event)

        response.headers["X-Request-ID"] = str(request_id)

        return response
