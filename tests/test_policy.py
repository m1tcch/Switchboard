from datetime import datetime, timedelta, timezone

import pytest

from switchboard.policy import Policy, resolve_time_range
from switchboard.util import Refused

NOW = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
P = Policy()


def test_default_range_24h():
    tr = resolve_time_range(None, None, P, NOW)
    assert tr.end == NOW and tr.start == NOW - timedelta(hours=24)


def test_agent_range_used():
    tr = resolve_time_range("2026-12-01T00:00:00Z", "2026-12-02T00:00:00+00:00", P, NOW)
    assert tr.iso() == ("2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z")


def test_only_to_uses_default_length():
    tr = resolve_time_range(None, "2026-12-02T00:00:00Z", P, NOW)
    assert tr.end - tr.start == timedelta(hours=24)


def test_relative_from():
    assert resolve_time_range("-7d", None, P, NOW).start == NOW - timedelta(days=7)
    assert resolve_time_range("-30m", None, P, NOW).start == NOW - timedelta(minutes=30)


def test_naive_timestamp_refused():
    with pytest.raises(Refused, match="timezone"):
        resolve_time_range("2026-12-01T00:00:00", None, P, NOW)


def test_garbage_refused():
    with pytest.raises(Refused, match="time_from"):
        resolve_time_range("last tuesday", None, P, NOW)


def test_reversed_refused():
    with pytest.raises(Refused, match="before"):
        resolve_time_range("2026-12-02T00:00:00Z", "2026-12-01T00:00:00Z", P, NOW)


def test_over_max_refused():
    with pytest.raises(Refused, match="30"):
        resolve_time_range("-31d", None, P, NOW)


def test_exactly_max_ok():
    resolve_time_range("-30d", None, P, NOW)


def test_future_end_refused():
    with pytest.raises(Refused, match="future"):
        resolve_time_range(None, "2027-01-01T00:00:00Z", P, NOW)


def test_merge_override_order():
    p = Policy.merge({"max_range_days": 10}, None, {"max_range_days": 5, "concurrency": 1})
    assert (p.max_range_days, p.concurrency, p.default_range_hours) == (5, 1, 24)


def test_merge_unknown_key_raises():
    from switchboard.util import SwitchboardError
    with pytest.raises(SwitchboardError):
        Policy.merge({"budget": 5})
