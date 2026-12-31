from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from ai_engine.phase20.dataset import generate_dataset
from ai_engine.phase20.inference import score_windows
from ai_engine.phase20.model import train_models
from ai_engine.phase20.storage import save_assessments
from backend.main import app
from database.connection import SessionLocal
from database.ml_models import MLAssessmentRecord

BASE = "/api/v1/ml"


def test_ml_persistence_and_authenticated_api(admin_client):
    assessments = score_windows(
        train_models(),
        generate_dataset().tail(1),
    )

    hostname = f"ml-test-{uuid4().hex}"
    assessments[0]["hostname"] = hostname

    try:
        with SessionLocal.begin() as session:
            save_assessments(session, assessments)
            save_assessments(session, assessments)

        with SessionLocal() as session:
            record = session.scalars(
                select(MLAssessmentRecord).where(
                    MLAssessmentRecord.hostname == hostname
                )
            ).one()

            assessment_id = record.id

        with TestClient(app) as anonymous:
            assert (
                anonymous.get(f"{BASE}/assessments/{assessment_id}").status_code == 401
            )

        response = admin_client.get(f"{BASE}/assessments/{assessment_id}")

        assert response.status_code == 200
        assert response.json()["hostname"] == hostname
        assert response.json()["experimental"] is True

    finally:
        with SessionLocal.begin() as session:
            session.execute(
                delete(MLAssessmentRecord).where(
                    MLAssessmentRecord.hostname == hostname
                )
            )
