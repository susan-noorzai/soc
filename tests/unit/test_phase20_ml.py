import math

import pytest

from ai_engine.phase20.dataset import generate_dataset, split_dataset
from ai_engine.phase20.features import FEATURES
from ai_engine.phase20.inference import score_windows
from ai_engine.phase20.model import train_models


@pytest.fixture(scope="module")
def bundle():
    return train_models()


def test_ml_feature_engineering():
    dataset = generate_dataset()
    assert len(dataset) == 480
    assert all(feature in dataset.columns for feature in FEATURES)
    assert "label" not in FEATURES


def test_ml_temporal_split():
    train, calibration, test = split_dataset(generate_dataset())

    assert len(train) == 288
    assert len(calibration) == 96
    assert len(test) == 96

    assert train["window_start"].max() < calibration["window_start"].min()
    assert calibration["window_start"].max() < test["window_start"].min()


def test_ml_training_evaluation(bundle):
    assert bundle.report["experimental"] is True

    for model in [
        "isolation_forest",
        "logistic_regression",
        "illustrative_rule_baseline",
    ]:
        for metric in ["precision", "recall", "f1"]:
            assert 0 <= bundle.report[model][metric] <= 1


def test_ml_inference(bundle):
    results = score_windows(bundle, generate_dataset().tail(5))

    assert len(results) == 5

    for item in results:
        assert math.isfinite(item["anomaly_score"])
        assert 0 <= item["class_score"] <= 1
        assert len(item["explanations"]) <= 3
