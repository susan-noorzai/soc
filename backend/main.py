from fastapi import FastAPI, HTTPException

from backend.routers.alert_workflow import router as workflow_router
from backend.routers.alerts import router as alerts_router
from backend.routers.events import router as events_router
from backend.schemas.security_event import SecurityEvent
from backend.services.normalizer import EventNormalizer
from detection.engine import DetectionEngine

app = FastAPI(
    title="SentinelSOC",
    description="AI-enhanced Security Operations Center",
    version="0.1.0",
)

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

app.include_router(workflow_router)
app.include_router(alerts_router)
