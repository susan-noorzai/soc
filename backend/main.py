from fastapi import Depends, FastAPI, HTTPException

from backend.core.audit_middleware import install_login_audit
from backend.core.auth_dependencies import require_permission
from backend.core.http_security import install_http_security
from backend.core.permissions import Permission
from backend.routers import machine_learning, soar, vulnerability_management
from backend.routers.alert_workflow import router as workflow_router
from backend.routers.alerts import router as alerts_router
from backend.routers.audit import router as audit_router
from backend.routers.auth import router as auth_router
from backend.routers.collector_events import router as collector_events_router
from backend.routers.events import router as events_router
from backend.routers.session_lifecycle import router as session_router
from backend.routers.threat_intelligence import router as threat_intelligence_router
from backend.routers.users import router as users_router
from backend.schemas.security_event import SecurityEvent
from backend.services.normalizer import EventNormalizer
from detection.engine import DetectionEngine

app = FastAPI(
    title="SentinelSOC",
    description="AI-enhanced Security Operations Center",
    version="0.1.0",
)

install_http_security(app)
install_login_audit(app)


detection_engine = DetectionEngine()
normalizer = EventNormalizer()


@app.get("/")
def root():
    return {
        "application": "SentinelSOC",
        "version": "0.1.0",
        "status": "running",
    }


@app.get("/health")
def health_check():
    return {"status": "healthy"}


@app.post(
    "/api/v1/events/analyze",
    response_model=SecurityEvent,
    dependencies=[Depends(require_permission(Permission.ANALYZE_EVENTS))],
)
def analyze_event(event: SecurityEvent):
    try:
        normalized_event = normalizer.normalize(event)
    except ValueError as error:
        raise HTTPException(
            status_code=422,
            detail="Invalid security event after normalization",
        ) from error

    return detection_engine.analyze(normalized_event)


app.include_router(events_router)
app.include_router(collector_events_router)
app.include_router(threat_intelligence_router)

app.include_router(workflow_router)
app.include_router(alerts_router)

app.include_router(auth_router)
app.include_router(audit_router)

app.include_router(users_router)
app.include_router(session_router)
app.include_router(vulnerability_management.router)
app.include_router(machine_learning.router)
app.include_router(soar.router)
