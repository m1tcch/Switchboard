"""HTTP transport to Elasticsearch, directly or through the Kibana Console proxy.

* Every request goes through guard.check_request (read-only allowlist) before it leaves the process.
* Requests carry standard Chromium browser headers only; no client-library identification headers.
* Credentials come from the OS vault and never appear in return values or the audit log.
"""

from __future__ import annotations

import base64
import time
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import quote, urlencode

import httpx

from . import guard
from .config import HarnessError, Profile, chromium_headers


class AuthError(HarnessError):
    pass


@dataclass
class Response:
    status: int
    data: Any
    elapsed_ms: int
    method: str
    path: str          # Elasticsearch path actually requested (inside the proxy, in Kibana mode)
    transport_url: str  # URL actually contacted (no credentials)


def _encode_path(path: str, params: dict[str, Any] | None) -> str:
    if params:
        return f"{path}?{urlencode({k: v for k, v in params.items()})}"
    return path


class ElasticClient:
    def __init__(self, profile: Profile, creds: dict[str, Any] | None,
                 on_creds_update: Callable[[dict[str, Any]], None] | None = None,
                 transport: httpx.BaseTransport | None = None):
        self.profile = profile
        self.creds = creds
        self.on_creds_update = on_creds_update
        verify: Any = profile.ca_cert if (profile.verify_tls and profile.ca_cert) else profile.verify_tls
        self._http = httpx.Client(
            verify=verify,
            timeout=profile.timeout_seconds,
            follow_redirects=False,
            headers=chromium_headers(profile.user_agent),
            transport=transport,
        )
        # httpx adds its own User-Agent only when none is set; make sure no library header remains.
        for h in ("X-Elastic-Client-Meta",):
            self._http.headers.pop(h, None)

    def close(self) -> None:
        self._http.close()

    # ------------------------------------------------------------------ auth headers
    def _auth_headers(self) -> tuple[dict[str, str], dict[str, str]]:
        """Return (headers, cookies)."""
        c = self.creds
        if not c:
            raise AuthError("Not logged in. A human must run: eh login")
        t = c.get("type")
        if t == "apikey":
            return {"Authorization": f"ApiKey {c['value']}"}, {}
        if t == "bearer":
            return {"Authorization": f"Bearer {c['access_token']}"}, {}
        if t == "basic":
            tok = base64.b64encode(f"{c['username']}:{c['password']}".encode()).decode()
            return {"Authorization": f"Basic {tok}"}, {}
        if t == "cookie":
            return {"Cookie": f"{c.get('cookie_name', 'sid')}={c['value']}"}, {}
        raise AuthError(f"Unknown credential type {t!r}")

    def _kibana_headers(self) -> dict[str, str]:
        return {
            "kbn-xsrf": "true",
            "x-elastic-internal-origin": "Kibana",
            "Origin": self.profile.url,
            "Referer": f"{self.profile.url}/app/dev_tools",
        }

    # ------------------------------------------------------------------ requests
    def request(self, method: str, path: str, params: dict[str, Any] | None = None,
                body: Any = None) -> Response:
        method = method.upper()
        guard.check_request(method, path, params, body)
        resp = self._send(method, path, params, body)
        if resp.status == 401 and self.creds and self.creds.get("type") == "bearer" \
                and self.creds.get("refresh_token"):
            if self._refresh_bearer():
                resp = self._send(method, path, params, body)
        if resp.status == 401:
            raise AuthError("Elastic rejected the credentials (401): session expired or invalid. "
                            "A human must run: eh login")
        return resp

    def _send(self, method: str, path: str, params: dict[str, Any] | None, body: Any) -> Response:
        headers, cookies = self._auth_headers()
        es_path = _encode_path(path, params)
        t0 = time.monotonic()
        try:
            if self.profile.mode == "kibana":
                url = f"{self.profile.url}/api/console/proxy"
                q = {"path": es_path, "method": method}
                r = self._http.post(url, params=q, json=body if body is not None else None,
                                    headers={**headers, **self._kibana_headers()})
                transport_url = f"{url}?{urlencode(q)}"
            else:
                url = f"{self.profile.url}{es_path}"
                r = self._http.request(method, url, json=body if body is not None else None,
                                       headers=headers)
                transport_url = url
        except httpx.HTTPError as e:
            raise HarnessError(f"Network error contacting Elastic: {type(e).__name__}: {e}") from None
        elapsed = int((time.monotonic() - t0) * 1000)
        try:
            data = r.json()
        except ValueError:
            data = {"_non_json_body": r.text[:2000]}
        return Response(r.status_code, data, elapsed, method, es_path, transport_url)

    def _refresh_bearer(self) -> bool:
        try:
            r = self._auth_post("/_security/oauth2/token",
                                {"grant_type": "refresh_token",
                                 "refresh_token": self.creds["refresh_token"]}, auth=None)
        except HarnessError:
            return False
        if r.status_code != 200:
            return False
        self.creds = _bearer_from_token_response(r.json())
        if self.on_creds_update:
            self.on_creds_update(self.creds)
        return True

    def _auth_post(self, path: str, body: dict[str, Any],
                   auth: tuple[str, str] | None) -> httpx.Response:
        """Login-flow requests only (token grant / Kibana login). Restricted to guard.AUTH_ONLY."""
        if ("POST", path) not in guard.AUTH_ONLY:
            raise guard.ReadOnlyViolation(f"{path} is not an auth endpoint")
        headers: dict[str, str] = {}
        if auth:
            headers["Authorization"] = "Basic " + base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
        if self.profile.mode == "kibana" and path.startswith("/internal/"):
            headers.update(self._kibana_headers())
            url = f"{self.profile.url}{path}"
        elif self.profile.mode == "kibana":
            # token grant through the console proxy
            headers.update(self._kibana_headers())
            url = f"{self.profile.url}/api/console/proxy?{urlencode({'path': path, 'method': 'POST'})}"
        else:
            url = f"{self.profile.url}{path}"
        try:
            return self._http.post(url, json=body, headers=headers)
        except httpx.HTTPError as e:
            raise HarnessError(f"Network error during login: {type(e).__name__}: {e}") from None

    # ------------------------------------------------------------------ login flows (human CLI only)
    def login_password(self, username: str, password: str,
                       allow_store_password: bool) -> dict[str, Any]:
        """Exchange username/password for a session; the password itself is not stored by default."""
        if self.profile.mode == "kibana":
            body = {
                "providerType": self.profile.kibana_provider_type,
                "providerName": self.profile.kibana_provider_name,
                "currentURL": f"{self.profile.url}/login",
                "params": {"username": username, "password": password},
            }
            r = self._auth_post("/internal/security/login", body, auth=None)
            if r.status_code not in (200, 204):
                raise AuthError(f"Kibana login failed (HTTP {r.status_code}).")
            sid = r.cookies.get("sid")
            if not sid:
                for name, value in r.cookies.items():
                    sid, cname = value, name
                    break
                else:
                    raise AuthError("Kibana login returned no session cookie.")
            else:
                cname = "sid"
            self.creds = {"type": "cookie", "cookie_name": cname, "value": sid,
                          "obtained_at": int(time.time()), "username": username}
            return self.creds
        # Elasticsearch: try the token service (password grant) first.
        r = self._auth_post("/_security/oauth2/token",
                            {"grant_type": "password", "username": username, "password": password},
                            auth=(username, password))
        if r.status_code == 200:
            self.creds = _bearer_from_token_response(r.json())
            self.creds["username"] = username
            return self.creds
        if r.status_code == 401:
            raise AuthError("Username/password rejected (401).")
        if not allow_store_password:
            raise AuthError(
                f"Token service unavailable for this user (HTTP {r.status_code}). Re-run login with "
                "--store-password to keep the password in Windows Credential Manager and use Basic auth, "
                "or use an API key (recommended).")
        self.creds = {"type": "basic", "username": username, "password": password}
        return self.creds

    def login_apikey(self, encoded: str | None = None, key_id: str | None = None,
                     api_key: str | None = None) -> dict[str, Any]:
        if not encoded:
            if not (key_id and api_key):
                raise AuthError("Provide the encoded API key, or both id and api_key.")
            encoded = base64.b64encode(f"{key_id}:{api_key}".encode()).decode()
        self.creds = {"type": "apikey", "value": encoded.strip()}
        return self.creds

    def login_cookie(self, value: str, cookie_name: str = "sid") -> dict[str, Any]:
        if self.profile.mode != "kibana":
            raise AuthError("Session-cookie login is only supported in kibana mode.")
        self.creds = {"type": "cookie", "cookie_name": cookie_name, "value": value.strip(),
                      "obtained_at": int(time.time())}
        return self.creds


def _bearer_from_token_response(d: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "bearer",
        "access_token": d["access_token"],
        "refresh_token": d.get("refresh_token"),
        "expires_at": int(time.time()) + int(d.get("expires_in", 1200)),
    }


# Privileges whose presence means the credential *could* modify data or the cluster.
WRITE_CLUSTER_PRIVS = ["all", "manage", "manage_security", "manage_api_key", "manage_ingest_pipelines",
                       "manage_index_templates", "manage_ilm", "manage_pipeline"]
WRITE_INDEX_PRIVS = ["all", "write", "index", "create", "create_doc", "delete", "delete_index",
                     "manage", "create_index"]


PRIV_CHECK_PATH = "/_security/user/_has_privileges"
PRIV_CHECK_BODY = {"cluster": WRITE_CLUSTER_PRIVS,
                   "index": [{"names": ["*"], "privileges": WRITE_INDEX_PRIVS}]}


def parse_privileges(status: int, d: Any) -> dict[str, Any]:
    """Interpret a _has_privileges response: which write-capable privileges this credential holds."""
    if status != 200 or not isinstance(d, dict):
        return {"checked": False, "status": status, "write_capable": None}
    cluster_w = [k for k, v in d.get("cluster", {}).items() if v]
    index_w = [k for k, v in d.get("index", {}).get("*", {}).items() if v]
    return {"checked": True, "username": d.get("username"), "write_capable": bool(cluster_w or index_w),
            "cluster_write_privileges": cluster_w, "index_write_privileges_on_*": index_w}


def es_quote_index(index: str) -> str:
    return quote(guard.validate_index(index), safe="*,-_.:+")


def es_quote_id(doc_id: str) -> str:
    return quote(doc_id, safe="")
