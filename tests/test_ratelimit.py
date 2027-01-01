import pytest

import ratelimit
from ratelimit import RateLimiter


@pytest.fixture
def clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(ratelimit.time, "monotonic", lambda: now[0])
    return now


def test_limit_opens_again_when_the_oldest_hit_expires(clock):
    limiter = RateLimiter(2)
    assert limiter.hit("bob") == 0
    clock[0] += 20
    assert limiter.hit("bob") == 0
    assert limiter.hit("bob") == 40
    assert limiter.hit("carol") == 0
    clock[0] += 40
    assert limiter.hit("bob") == 0
    assert limiter.hit("bob") == 20


def test_old_keys_are_forgotten(clock):
    limiter = RateLimiter(2)
    for i in range(50):
        limiter.hit(f"user{i}")
    clock[0] += 61
    limiter.hit("bob")
    assert list(limiter._hits) == ["bob"]


def test_a_limit_below_one_is_rejected():
    with pytest.raises(ValueError):
        RateLimiter(0)
