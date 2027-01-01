"""Query policy (global → case → connection) and time-range resolution for search calls."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, fields
from datetime import datetime, timedelta, timezone

from .util import Refused, SwitchboardError

FUTURE_SLACK = timedelta(minutes=5)
_REL = re.compile(r"^-(\d+)([mhd])$")
_UNITS = {"m": "minutes", "h": "hours", "d": "days"}


@dataclass(frozen=True)
class Policy:
    default_range_hours: int = 24
    max_range_days: int = 30
    concurrency: int = 2
    rate_per_min: int = 30
    page_rows: int = 500  # rows returned per call when the agent sets no limit; get_query pages through the rest

    @classmethod
    def merge(cls, *overrides: dict | None) -> "Policy":
        names = {f.name for f in fields(cls)}
        vals = asdict(cls())
        for o in overrides:
            for k, v in (o or {}).items():
                if k not in names:
                    raise SwitchboardError(f"Unknown policy setting {k!r}. Known: {sorted(names)}")
                if not isinstance(v, int) or isinstance(v, bool) or v < 1:
                    raise SwitchboardError(f"Policy setting {k} must be a positive integer.")
                vals[k] = v
        return cls(**vals)

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class TimeRange:
    start: datetime
    end: datetime

    def iso(self) -> tuple[str, str]:
        f = lambda d: d.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        return f(self.start), f(self.end)


def _parse(value: str, name: str, now: datetime) -> datetime:
    v = value.strip()
    m = _REL.match(v)
    if m:
        if name != "time_from":
            raise Refused("time_range", f"{name}: relative times are only accepted for time_from")
        try:
            return now - timedelta(**{_UNITS[m.group(2)]: int(m.group(1))})
        except (OverflowError, ValueError):
            raise Refused("time_range", f"{name} {value!r} is too far back") from None
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00") if v.endswith("Z") else v)
    except ValueError:
        raise Refused("time_range", f"{name} {value!r} is not ISO 8601 (e.g. 2026-12-01T00:00:00Z) "
                                    "or a relative time like -24h / -7d") from None
    if d.tzinfo is None:
        raise Refused("time_range", f"{name} {value!r} has no timezone; add Z or an offset such as +00:00")
    return d.astimezone(timezone.utc)


def resolve_time_range(time_from: str | None, time_to: str | None, policy: Policy, now: datetime) -> TimeRange:
    default = timedelta(hours=policy.default_range_hours)
    end = _parse(time_to, "time_to", now) if time_to else now
    start = _parse(time_from, "time_from", now) if time_from else end - default
    if start >= end:
        raise Refused("time_range", "time_from must be before time_to")
    if end > now + FUTURE_SLACK:
        raise Refused("time_range", "time_to is in the future")
    if end - start > timedelta(days=policy.max_range_days):
        raise Refused("time_range", f"range is longer than the maximum of {policy.max_range_days} days")
    return TimeRange(start, end)
