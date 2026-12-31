"""Paths, connection profiles, active case/profile selection and small shared helpers."""

from __future__ import annotations

import contextlib
import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterator

# A standard desktop Chromium (Google Chrome on Windows) user agent. Requests never identify
# themselves as Claude, Anthropic, Python, httpx or any automation library.
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
)
_FORBIDDEN_UA_TOKENS = (
    "claude", "anthropic", "python", "httpx", "requests", "urllib", "aiohttp", "mcp",
    "curl", "wget", "bot", "spider", "crawler", "elasticsearch-py", "elastic-transport",
    "harness",
)

MAX_SIZE_HARD_LIMIT = 10_000


class HarnessError(Exception):
    """Base error. Messages are safe to show to the agent (never contain secrets)."""


def harness_home() -> Path:
    env = os.environ.get("EH_HOME")
    home = Path(env) if env else Path(__file__).resolve().parents[1] / "harness_data"
    home.mkdir(parents=True, exist_ok=True)
    return home


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def validate_user_agent(ua: str) -> str:
    ua = ua.strip()
    low = ua.lower()
    if not low.startswith("mozilla/5.0") or "chrome/" not in low:
        raise HarnessError("User-Agent must be a standard Chromium browser string (Mozilla/5.0 ... Chrome/...).")
    bad = [t for t in _FORBIDDEN_UA_TOKENS if t in low]
    if bad:
        raise HarnessError(f"User-Agent contains forbidden token(s): {bad}")
    return ua


def chromium_headers(user_agent: str) -> dict[str, str]:
    """Headers a Chromium browser would send with a fetch() of JSON."""
    m = re.search(r"Chrome/(\d+)", user_agent)
    major = m.group(1) if m else "143"
    platform = "Windows"
    if "Macintosh" in user_agent:
        platform = "macOS"
    elif "Linux" in user_agent and "Android" not in user_agent:
        platform = "Linux"
    return {
        "User-Agent": user_agent,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "en-US,en;q=0.9",
        "sec-ch-ua": f'"Google Chrome";v="{major}", "Chromium";v="{major}", "Not_A Brand";v="24"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": f'"{platform}"',
    }


@dataclass
class Profile:
    name: str
    url: str
    mode: str = "elasticsearch"          # "elasticsearch" (direct REST) or "kibana" (via Console proxy)
    verify_tls: bool = True
    ca_cert: str | None = None
    user_agent: str = DEFAULT_USER_AGENT
    kibana_provider_type: str = "basic"
    kibana_provider_name: str = "basic"
    timeout_seconds: float = 60.0
    max_size: int = 1000                 # max hits per search returned/stored
    extra: dict[str, Any] = field(default_factory=dict)

    def validate(self) -> "Profile":
        if self.mode not in ("elasticsearch", "kibana"):
            raise HarnessError("mode must be 'elasticsearch' or 'kibana'")
        if not re.match(r"^https?://[^\s/]+", self.url):
            raise HarnessError("url must start with http:// or https://")
        self.url = self.url.rstrip("/")
        self.user_agent = validate_user_agent(self.user_agent)
        if not (1 <= int(self.max_size) <= MAX_SIZE_HARD_LIMIT):
            raise HarnessError(f"max_size must be 1..{MAX_SIZE_HARD_LIMIT}")
        return self

    def public_dict(self) -> dict[str, Any]:
        return asdict(self)


def _profiles_path() -> Path:
    return harness_home() / "profiles.json"


def _active_path() -> Path:
    return harness_home() / "active.json"


def _read_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path: Path, data: Any) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def load_profiles() -> dict[str, Profile]:
    raw = _read_json(_profiles_path(), {})
    return {k: Profile(**v) for k, v in raw.items()}


def save_profile(profile: Profile) -> None:
    profile.validate()
    with file_lock(_profiles_path()):
        raw = _read_json(_profiles_path(), {})
        raw[profile.name] = profile.public_dict()
        _write_json(_profiles_path(), raw)


def get_profile(name: str | None = None) -> Profile:
    name = name or get_active().get("profile")
    if not name:
        raise HarnessError("No active connection profile. A human must run: eh configure ... && eh login")
    profiles = load_profiles()
    if name not in profiles:
        raise HarnessError(f"Unknown profile '{name}'.")
    return profiles[name].validate()


def get_active() -> dict[str, str]:
    return _read_json(_active_path(), {})


def set_active(**kwargs: str) -> None:
    with file_lock(_active_path()):
        data = _read_json(_active_path(), {})
        data.update({k: v for k, v in kwargs.items() if v is not None})
        _write_json(_active_path(), data)


@contextlib.contextmanager
def file_lock(path: Path, timeout: float = 30.0) -> Iterator[None]:
    """Cross-process exclusive lock (the MCP server and the human CLI write concurrently)."""
    lock_path = Path(str(path) + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT)
    try:
        if os.name == "nt":
            import msvcrt

            deadline = time.monotonic() + timeout
            while True:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        raise HarnessError(f"Timed out waiting for lock {lock_path}")
                    time.sleep(0.05)
            try:
                yield
            finally:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)
