"""Caller identity: the User-Agent and fixed headers sent on every platform request."""

from __future__ import annotations

import re

from .util import SwitchboardError

DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36")
FORBIDDEN_EXTRA = {"authorization", "cookie", "host", "proxy-authorization"}
_HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,64}$")


def _client_hints(ua: str) -> dict[str, str]:
    m = re.search(r"Chrome/(\d+)", ua)
    if not m or "Mozilla/5.0" not in ua:
        return {}
    major = m.group(1)
    platform = "macOS" if "Macintosh" in ua else "Linux" if ("Linux" in ua and "Android" not in ua) else "Windows"
    return {"sec-ch-ua": f'"Google Chrome";v="{major}", "Chromium";v="{major}", "Not_A Brand";v="24"',
            "sec-ch-ua-mobile": "?0", "sec-ch-ua-platform": f'"{platform}"'}


def headers(cfg: dict | None) -> dict[str, str]:
    cfg = cfg or {}
    ua = cfg.get("user_agent", DEFAULT_UA)
    if not isinstance(ua, str) or not ua.strip():
        raise SwitchboardError("User-Agent cannot be empty.")
    out = {"User-Agent": ua.strip(), "Accept": "application/json, text/plain, */*",
           "Accept-Language": "en-US,en;q=0.9"}
    if cfg.get("client_hints", True):
        out.update(_client_hints(ua))
    for name, value in (cfg.get("extra_headers") or {}).items():
        if not _HEADER_NAME.match(name) or name.lower() in FORBIDDEN_EXTRA:
            raise SwitchboardError(f"Header {name!r} cannot be set as a caller header.")
        if not isinstance(value, str) or "\n" in value or "\r" in value:
            raise SwitchboardError(f"Header {name!r} must be a single-line string.")
        out[name] = value
    return out
