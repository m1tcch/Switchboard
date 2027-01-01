"""Browser login helper.

The analyst starts a browser sign-in on a connection page. Switchboard shows a one-time link (valid 10 minutes).
`switchboard browser-login <link>` on the analyst's desktop opens Chrome at the platform with the connection's user
agent, waits while the analyst signs in (SSO and MFA included) and closes the window, then sends the platform's
cookies to that link. Switchboard stores them as the connection's session-cookie credential. The cookies never pass
through the terminal or the agent.
"""

from __future__ import annotations

import secrets
import threading
import time

from .util import SwitchboardError

TICKET_SECONDS = 600
# the session cookie each platform's cookie sign-in expects; None means the whole Cookie header
COOKIE = {"elastic": "sid", "wazuh": "security_authentication", "velociraptor": "VelociraptorAuth", "splunk": None}


class Tickets:
    def __init__(self):
        self._t: dict[str, tuple[int, float]] = {}
        self._lock = threading.Lock()

    def create(self, conn_id: int) -> str:
        t = secrets.token_urlsafe(32)
        with self._lock:
            now = time.monotonic()
            self._t = {k: v for k, v in self._t.items() if v[1] > now}
            self._t[t] = (conn_id, now + TICKET_SECONDS)
        return t

    def get(self, ticket: str) -> int | None:
        with self._lock:
            v = self._t.get(ticket)
            return v[0] if v and v[1] > time.monotonic() else None

    def consume(self, ticket: str) -> None:
        with self._lock:
            self._t.pop(ticket, None)


def cookie_inputs(platform: str, cookies, old_secret: dict | None) -> dict:
    """The connector's session_cookie sign-in inputs, from the cookies the browser sent."""
    if not isinstance(cookies, list) or not cookies or len(cookies) > 200:
        raise SwitchboardError("Send the browser's cookies as a list (1 to 200).")
    jar: dict[str, str] = {}
    for c in cookies:
        name, value = (c.get("name"), c.get("value")) if isinstance(c, dict) else (None, None)
        if not isinstance(name, str) or not isinstance(value, str) or not name or len(name) > 256 \
                or len(value) > 16384 or any(ch in name + value for ch in ";\r\n"):
            raise SwitchboardError("Each cookie needs a plain name and value.")
        jar[name] = value
    if platform not in COOKIE:
        raise SwitchboardError(f"{platform} has no session cookie sign-in.")
    want = COOKIE[platform]
    if want is None:
        return {"cookie": "; ".join(f"{k}={v}" for k, v in jar.items())}
    if want not in jar:
        raise SwitchboardError(f"No {want} cookie came back from the browser (it sent: {', '.join(sorted(jar))}). "
                               "Finish signing in until the platform's home page shows, then close the window and "
                               "run the helper again.")
    keep = {k: v for k, v in (old_secret or {}).items() if k in ("api_username", "api_password")}  # Wazuh server API
    return {"value": jar[want], "cookie_name": want, **keep}


def run(url: str, http=None, sync_playwright=None, sleep=time.sleep) -> dict:
    """The desktop side: sign in in a real browser, then hand the cookies to Switchboard."""
    import httpx
    http = http or httpx.Client(timeout=60)
    r = http.get(url)
    if r.status_code != 200:
        raise SystemExit("This sign-in link has expired or was already used. Start again on the connection page.")
    info = r.json()
    if sync_playwright is None:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            raise SystemExit("The login helper needs Playwright: pip install playwright. It uses your installed "
                             "Chrome; without Chrome, also run: playwright install chromium") from None
    cookies: list[dict] = []
    with sync_playwright() as p:
        try:
            browser = p.chromium.launch(headless=False, channel="chrome")
        except Exception:  # no Chrome installed: Playwright's own Chromium
            browser = p.chromium.launch(headless=False)
        ctx = browser.new_context(user_agent=info["user_agent"])
        ctx.new_page().goto(info["url"])
        print(f"Sign in to {info['url']} in the browser window. When the platform's home page shows, close the window.")
        while browser.is_connected() and ctx.pages:
            try:
                cookies = ctx.cookies([info["url"]])
            except Exception:  # the browser went away between checks: keep the last cookies seen
                break
            sleep(1)
        try:
            browser.close()
        except Exception:
            pass
    if not cookies:
        raise SystemExit("The browser sent no cookies for that site. Run the helper again and finish signing in.")
    r = http.post(url, json={"cookies": [{k: c.get(k) for k in ("name", "value", "domain", "path")} for c in cookies]})
    out = r.json()
    if r.status_code != 200:
        raise SystemExit(out.get("error") or f"Switchboard answered HTTP {r.status_code}")
    print(f"Signed in: {out.get('status')}. You can close this terminal.")
    return out
