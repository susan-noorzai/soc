"""Tests for correlation configuration."""

import pytest

from correlation.config import CorrelationConfig


def test_default_configuration():
    config = CorrelationConfig()

    assert config.brute_force_threshold == 5
    assert config.brute_force_window_seconds == 300
    assert config.password_spray_threshold == 5
    assert config.password_spray_window_seconds == 600
    assert config.suspicious_login_threshold == 5
    assert config.suspicious_login_window_seconds == 600


def test_custom_configuration():
    config = CorrelationConfig(
        brute_force_threshold=10,
        brute_force_window_seconds=900,
    )

    assert config.brute_force_threshold == 10
    assert config.brute_force_window_seconds == 900


@pytest.mark.parametrize(
    "field",
    [
        "brute_force_threshold",
        "brute_force_window_seconds",
        "password_spray_threshold",
        "password_spray_window_seconds",
        "suspicious_login_threshold",
        "suspicious_login_window_seconds",
    ],
)
@pytest.mark.parametrize("value", [0, -1])
def test_invalid_configuration(field, value):
    with pytest.raises(ValueError):
        CorrelationConfig(**{field: value})


def test_invalid_configuration_type():
    with pytest.raises(ValueError):
        CorrelationConfig(brute_force_threshold=True)
