"""Login throttling security tests."""

from concurrent.futures import ThreadPoolExecutor

from backend.core.login_rate_limit import LoginRateLimiter


def test_account_limit():
    limiter = LoginRateLimiter(account_limit=2)

    assert limiter.check("alice", "192.0.2.1") is None
    assert limiter.check("alice", "192.0.2.1") is None
    assert limiter.check("alice", "192.0.2.1") is not None


def test_account_limit_across_ips():
    limiter = LoginRateLimiter(account_limit=2)

    assert limiter.check("alice", "192.0.2.1") is None
    assert limiter.check("alice", "192.0.2.2") is None
    assert limiter.check("alice", "192.0.2.3") is not None


def test_ip_limit_across_accounts():
    limiter = LoginRateLimiter(ip_limit=2)

    assert limiter.check("alice", "192.0.2.1") is None
    assert limiter.check("bob", "192.0.2.1") is None
    assert limiter.check("charlie", "192.0.2.1") is not None


def test_username_normalization():
    limiter = LoginRateLimiter(account_limit=1)

    assert limiter.check("alice", "192.0.2.1") is None
    assert limiter.check(" ALICE ", "192.0.2.2") is not None


def test_independent_users():
    limiter = LoginRateLimiter(account_limit=1)

    assert limiter.check("alice", "192.0.2.1") is None
    assert limiter.check("bob", "192.0.2.1") is None


def test_window_expiration():
    now = [0.0]

    limiter = LoginRateLimiter(
        account_limit=1,
        window_seconds=10,
        clock=lambda: now[0],
    )

    assert limiter.check("alice", "192.0.2.1") is None
    assert limiter.check("alice", "192.0.2.1") == 10

    now[0] = 10

    assert limiter.check("alice", "192.0.2.1") is None


def test_bounded_memory():
    now = [0.0]

    limiter = LoginRateLimiter(
        max_buckets=2,
        window_seconds=10,
        clock=lambda: now[0],
    )

    assert limiter.check("alice", "192.0.2.1") is None
    assert limiter.check("bob", "192.0.2.1") == 10
    assert len(limiter.buckets) == 2

    now[0] = 10

    assert limiter.check("bob", "192.0.2.1") is None


def test_concurrent_attempts():
    limiter = LoginRateLimiter(account_limit=4)

    def attempt(_):
        return limiter.check("alice", "192.0.2.1")

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(attempt, range(20)))

    assert results.count(None) == 4
