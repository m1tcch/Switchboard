"""User-Agent sent on every outbound request.

A standard desktop Chromium UA string is used for all harness traffic: the Graph,
Log Analytics and ARM calls (gateway) and the token-endpoint calls made by
azure-identity (via ForceUserAgentPolicy, which replaces the SDK's own
`azsdk-python-identity` UA). The browser sign-in itself happens in your real browser.
With auth_mode=broker, token calls are made by the Windows WAM broker, not by
this process, so their UA is whatever Windows sends.

This does not hide the activity from the tenant: Entra sign-in logs still record
the app registration's client ID and the signed-in analyst, and every request is
recorded in the harness's own audit log (including this UA string).
"""

from azure.core.pipeline.policies import SansIOHTTPPolicy

BROWSER_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
)


class ForceUserAgentPolicy(SansIOHTTPPolicy):
    """Runs after azure-core's UserAgentPolicy and replaces the header outright."""

    def on_request(self, request):
        request.http_request.headers["User-Agent"] = BROWSER_USER_AGENT
