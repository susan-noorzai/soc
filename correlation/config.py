"""Configuration for security event correlation."""

from dataclasses import dataclass


@dataclass(frozen=True)
class CorrelationConfig:
    """Configurable detection thresholds."""

    brute_force_threshold: int = 5
    brute_force_window_seconds: int = 300

    password_spray_threshold: int = 5
    password_spray_window_seconds: int = 600

    suspicious_login_threshold: int = 5
    suspicious_login_window_seconds: int = 600

    def __post_init__(self):
        for name, value in vars(self).items():
            if type(value) is not int or value <= 0:
                raise ValueError(
                    f"{name} must be a positive integer"
                )


DEFAULT_CORRELATION_CONFIG = CorrelationConfig()
