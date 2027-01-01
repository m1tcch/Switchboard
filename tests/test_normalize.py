"""sb.time / sb.host / sb.user / sb.ip: one form across platforms, copied from the platform's own fields."""
import httpx
import pytest

from test_engine import make
from switchboard.normalize import normalize, utc_iso


@pytest.mark.parametrize("value,expected", [
    ("2026-12-31T10:00:00.000+02:00", "2026-12-31T08:00:00.000Z"),  # Splunk _time with offset
    ("2026-12-31T08:00:00Z", "2026-12-31T08:00:00.000Z"),
    ("2026-12-31 08:00:00", "2026-12-31T08:00:00.000Z"),  # Log Analytics style, no zone: UTC
    (1798704000, "2026-12-31T08:00:00.000Z"),  # epoch seconds
    (1798704000123, "2026-12-31T08:00:00.123Z"),  # epoch ms (CrowdStrike, SentinelOne)
    ("1798704000123456", "2026-12-31T08:00:00.123Z"),  # epoch µs as text (Velociraptor)
    ("not a time", None), (True, None), (None, None),
])
def test_utc_iso(value, expected):
    assert utc_iso(value) == expected


def test_each_platform_shape_maps_to_the_same_columns():
    rows = [
        {"_time": "2026-12-31T10:00:00.000+02:00", "host": "DC01", "user": "alice", "src_ip": "10.0.0.5"},  # Splunk
        {"@timestamp": "2026-12-31T08:00:00Z", "host.name": "dc01", "user.name": "alice",
         "source.ip": "10.0.0.5"},  # Elastic / Wazuh ECS
        {"TimeGenerated": "2026-12-31T08:00:00Z", "Computer": "dc01.acme.local", "TargetUserName": "alice",
         "IpAddress": "10.0.0.5"},  # Sentinel SecurityEvent
        {"@timestamp": 1798704000000, "ComputerName": "DC01", "UserName": "alice", "LocalIP": "10.0.0.5"},  # Falcon
        {"event.time": 1798704000000, "endpoint.name": "dc01", "src.process.user": "ACME\\alice",
         "src.endpoint.ip.address": "10.0.0.5"},  # SentinelOne
        {"metadata.event_timestamp": "2026-12-31T08:00:00Z", "principal.hostname": "dc01",
         "principal.user.userid": "alice", "principal.ip": ["10.0.0.5", "fe80::1"]},  # SecOps UDM
        {"last_seen_at": "1798704000000000", "os_info.hostname": "dc01", "last_ip": "10.0.0.5:51000"},  # Velociraptor
    ]
    cols, out = normalize(["x"], rows)
    assert cols == ["x", "sb.time", "sb.host", "sb.user", "sb.ip"]
    assert {r["sb.time"] for r in out} == {"2026-12-31T08:00:00.000Z"}
    assert {r["sb.host"] for r in out} == {"dc01"}  # lower-case short name; the platform's own field keeps its form
    assert {r.get("sb.user") for r in out} == {"alice", "acme\\alice", None}
    assert {r["sb.ip"] for r in out} == {"10.0.0.5"}
    assert out[0]["host"] == "DC01"  # raw fields untouched


def test_nothing_recognised_adds_nothing():
    cols, out = normalize(["a"], [{"a": 1}])
    assert cols == ["a"] and out == [{"a": 1}]


def test_results_carry_the_columns_and_they_can_be_cited(parts, monkeypatch):
    from switchboard.citations import verify
    rows = [{"_time": "2026-12-31T10:00:00+02:00", "ComputerName": "DC01"}]
    eng, agent, _ = make(parts, monkeypatch, handler=lambda r: httpx.Response(200, json={"rows": rows}))
    out = eng.submit(agent, "c1", "q", "p")
    assert out["rows"][0]["sb.host"] == "dc01" and "sb.time" in out["columns"]
    res = verify(parts.repo, "CASE1", [{"query_id": out["query_id"], "row": 0, "fields": {"sb.host": "dc01"}}])
    assert res and res[0]["fields"] == {"sb.host": "dc01"}
