from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select

from ai_engine.phase20.inference import assessment_summary
from backend.core.auth_dependencies import (
    DatabaseSession,
    require_permission,
)
from backend.core.permissions import Permission
from database.ml_models import MLAssessmentRecord

router = APIRouter(
    prefix="/api/v1/ml",
    tags=["Machine Learning"],
)

ReadAccess = Annotated[
    object,
    Depends(require_permission(Permission.READ_EVENTS)),
]


def assessment_response(item):
    return {
        "id": item.id,
        "model_id": item.model_id,
        "training_source": item.training_source,
        "experimental": True,
        "hostname": item.hostname,
        "window_start": item.window_start,
        "window_end": item.window_end,
        "anomaly_score": item.anomaly_score,
        "threshold": item.threshold,
        "is_anomaly": item.is_anomaly,
        "predicted_class": item.predicted_class,
        "class_score": item.class_score,
        "rule_flag": item.rule_flag,
        "features": item.features,
        "explanations": item.explanations,
        "evaluated_at": item.evaluated_at,
        "summary": assessment_summary(item),
    }


@router.get("/assessments")
def get_assessments(
    session: DatabaseSession,
    access: ReadAccess,
    anomalies_only: bool = False,
    model_id: str | None = Query(None, max_length=64),
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    query = select(MLAssessmentRecord)

    if anomalies_only:
        query = query.where(MLAssessmentRecord.is_anomaly.is_(True))

    if model_id:
        query = query.where(MLAssessmentRecord.model_id == model_id)

    records = session.scalars(
        query.order_by(
            MLAssessmentRecord.window_start.desc(),
            MLAssessmentRecord.id.desc(),
        )
        .offset(offset)
        .limit(limit)
    )

    return [assessment_response(item) for item in records]


@router.get("/assessments/{assessment_id}")
def get_assessment(
    assessment_id: int,
    session: DatabaseSession,
    access: ReadAccess,
):
    item = session.get(
        MLAssessmentRecord,
        assessment_id,
    )

    if item is None:
        raise HTTPException(404, "ML assessment not found")

    return assessment_response(item)


@router.get("/summary")
def get_ml_summary(
    session: DatabaseSession,
    access: ReadAccess,
    model_id: str | None = Query(None, max_length=64),
):
    total_query = select(func.count()).select_from(MLAssessmentRecord)

    anomaly_query = total_query.where(MLAssessmentRecord.is_anomaly.is_(True))

    if model_id:
        total_query = total_query.where(MLAssessmentRecord.model_id == model_id)

        anomaly_query = anomaly_query.where(MLAssessmentRecord.model_id == model_id)

    total = session.scalar(total_query) or 0
    anomalies = session.scalar(anomaly_query) or 0

    return {
        "total_assessments": total,
        "anomalous_assessments": anomalies,
        "non_anomalous_assessments": total - anomalies,
        "experimental": True,
        "model_id": model_id,
    }
