"""Common columns across platforms, so an agent can follow one host, user or IP from platform to platform:

  sb.time  UTC ISO 8601 with milliseconds and Z, from the platform's event time (ISO text or epoch s/ms/µs/ns)
  sb.host  lower-case short host name (domain dropped)
  sb.user  lower-case user name as the platform writes it (a DOMAIN\\ prefix stays)
  sb.ip    the first address, port dropped

They are copies from the platform's own fields, which stay untouched; the first field found wins (lists below).
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone

TIME = ("_time", "@timestamp", "timestamp", "TimeGenerated", "Timestamp", "event.time", "event.timestamp",
        "metadata.event_timestamp", "metadata.eventTimestamp", "udm.metadata.event_timestamp", "EventTime",
        "createdAt", "created_timestamp", "event.created", "last_seen_at", "create_time")
HOST = ("host", "host.name", "hostname", "host.hostname", "Computer", "ComputerName", "DeviceName", "computerName",
        "endpoint.name", "agent.name", "principal.hostname", "target.hostname", "os_info.hostname",
        "agentRealtimeInfo.agentComputerName", "device.hostname", "device_name", "Fqdn", "client_info.os_info.hostname")
USER = ("user", "user.name", "UserName", "user_name", "username", "AccountName", "TargetUserName", "SubjectUserName",
        "UserPrincipalName", "event.login.userName", "src.process.user", "principal.user.userid",
        "target.user.userid", "data.win.eventdata.targetUserName", "winlog.event_data.TargetUserName")
IP = ("src_ip", "source.ip", "client.ip", "ip", "IPAddress", "IpAddress", "ClientIP", "RemoteIP", "LocalIP",
      "src.endpoint.ip.address", "principal.ip", "agent.ip", "data.srcip", "last_ip", "external_ip", "aip")
_LOWER = {name: {n.lower() for n in names} for name, names in (("time", TIME), ("host", HOST), ("user", USER),
                                                                 ("ip", IP))}
_NUM = re.compile(r"^\d{9,19}(\.\d+)?$")


def utc_iso(v) -> str | None:
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, (int, float)) or (isinstance(v, str) and _NUM.match(v.strip())):
        n = float(v)
        for scale in (1, 1e3, 1e6, 1e9):  # seconds, ms, µs, ns: the first that lands between 1990 and 2100
            if 6.3e8 <= n / scale < 4.1e9:
                d = datetime.fromtimestamp(n / scale, timezone.utc)
                break
        else:
            return None
    elif isinstance(v, str):
        s = v.strip().replace(" ", "T", 1)
        try:
            d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return None
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)  # Log Analytics and others write UTC without a zone
    else:
        return None
    return d.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _host(v) -> str | None:
    s = str(v).strip().lower() if v not in (None, "") else ""
    if not s:
        return None
    try:
        ipaddress.ip_address(s)
        return s
    except ValueError:
        return s.split(".", 1)[0] or None


def _ip(v) -> str | None:
    if isinstance(v, list):
        v = v[0] if v else None
    s = str(v).strip() if v not in (None, "") else ""
    for cand in (s, s.rsplit(":", 1)[0] if s.count(":") == 1 else s, s.strip("[]").split("]")[0]):
        try:
            return str(ipaddress.ip_address(cand))
        except ValueError:
            continue
    return None


def _user(v) -> str | None:
    s = str(v).strip().lower() if v not in (None, "") else ""
    return s or None


CONVERT = (("sb.time", "time", utc_iso), ("sb.host", "host", _host), ("sb.user", "user", _user), ("sb.ip", "ip", _ip))


def normalize(columns: list[str], rows: list[dict]) -> tuple[list[str], list[dict]]:
    """Add the sb.* columns that any row has a value for. Rows are updated in place and returned."""
    if not rows:
        return columns, rows
    found: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        lower = {k.lower(): k for k in row}
        for col, kind, conv in CONVERT:
            if col in row:
                continue
            order = TIME if kind == "time" else HOST if kind == "host" else USER if kind == "user" else IP
            for name in order:
                k = lower.get(name.lower())
                if k is not None:
                    val = conv(row[k])
                    if val is not None:
                        row[col] = val
                        found.add(col)
                        break
    return list(columns) + [c for c, _, _ in CONVERT if c in found and c not in columns], rows
