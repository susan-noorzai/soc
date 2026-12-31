"""Thread-safe login throttling for the local SOC."""

from collections import deque
from math import ceil
from threading import Lock
from time import monotonic

from fastapi import Request


class LoginRateLimiter:
    """Enforce independent account and IP attempt limits."""

    def __init__(
        self,
        account_limit=10,
        ip_limit=120,
        window_seconds=60,
        max_buckets=10000,
        clock=monotonic,
    ):
        if min(
            account_limit,
            ip_limit,
            window_seconds,
        ) < 1 or max_buckets < 2:
            raise ValueError("Invalid rate limiter settings")

        self.account_limit = account_limit
        self.ip_limit = ip_limit
        self.window_seconds = window_seconds
        self.max_buckets = max_buckets
        self.clock = clock

        self.buckets = {}
        self.lock = Lock()

    def check(self, username: str, ip: str) -> int | None:
        """Consume an attempt or return a retry delay."""

        keys = (
            (
                ("account", username.strip().lower()),
                self.account_limit,
            ),
            (("ip", ip), self.ip_limit),
        )

        with self.lock:
            now = self.clock()
            cutoff = now - self.window_seconds

            for key, _ in keys:
                bucket = self.buckets.get(key)

                if bucket is not None:
                    while bucket and bucket[0] <= cutoff:
                        bucket.popleft()

                    if not bucket:
                        del self.buckets[key]

            retry = 0

            for key, limit in keys:
                bucket = self.buckets.get(key)

                if bucket is not None and len(bucket) >= limit:
                    retry = max(
                        retry,
                        ceil(
                            bucket[0] + self.window_seconds - now
                        ),
                    )

            if retry:
                return max(1, retry)

            missing = sum(
                key not in self.buckets
                for key, _ in keys
            )

            if len(self.buckets) + missing > self.max_buckets:
                for key, bucket in list(self.buckets.items()):
                    if bucket[-1] <= cutoff:
                        del self.buckets[key]

                missing = sum(
                    key not in self.buckets
                    for key, _ in keys
                )

                if len(self.buckets) + missing > self.max_buckets:
                    return self.window_seconds

            for key, _ in keys:
                self.buckets.setdefault(
                    key, deque()
                ).append(now)

            return None


state_lock = Lock()


def get_login_rate_limiter(request: Request) -> LoginRateLimiter:
    """Maintain an independent limiter for each application."""

    with state_lock:
        state = request.app.state

        if not hasattr(state, "login_rate_limiter"):
            state.login_rate_limiter = LoginRateLimiter()

        return state.login_rate_limiter
