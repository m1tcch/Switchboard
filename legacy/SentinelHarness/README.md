# Sentinel Harness

A read-only, fully audited harness that lets Claude (Claude Code, via MCP) run queries for a
security investigation **as you**, using your own org SSO sign-in, against:

- **Microsoft Defender XDR advanced hunting** (Graph `security/runHuntingQuery`)
- **Microsoft Sentinel incidents** (Sentinel ARM API) and **Defender XDR incidents/alerts** (Graph)
- **Log Analytics** (the Sentinel workspace, `api.loganalytics.io` query API)

You approve hypotheses. Claude may only record findings that cite exact rows and values from
stored query results, and the harness checks each cited value before accepting it.

## How it fits together

```
 you (terminal)                         Claude Code
 sentinel-harness login/approve/...     MCP tools (query, propose, record)
          │                                     │
          ▼                                     ▼
   ┌───────────── investigation service ─────────────┐
   │ KQL guard → hypothesis gate → read-only gateway  │──► Graph / Log Analytics / ARM
   │ evidence store (SHA-256, read-only files)        │     (delegated token, read scopes,
   │ hash-chained audit log (single source of truth)  │      Chromium User-Agent)
   └──────────────────────────────────────────────────┘
```

## Controls

| Requirement | How it is enforced |
|---|---|
| Your identity, org SSO | Delegated sign-in as you (MFA and Conditional Access apply). Claude's MCP server only acquires tokens **silently** from your session; it cannot prompt, and stops working when the session expires. **No app registration required** — see the two options below. |
| Read-only | 1) **Dedicated app** (Option B): only read scopes are requested (`ThreatHunting.Read.All`, `SecurityIncident.Read.All`, `SecurityAlert.Read.All`, Log Analytics `Data.Read`, ARM `user_impersonation`), and any extra scope in a token is refused. **Shared client / az** (Option A): the token may carry broader scopes you don't control — that is **logged as a warning**, and read-only rests on layers 3–5. 2) `SentinelPlatform.DelegatedAccess`, app-only tokens and wrong-tenant tokens are always refused, both modes. 3) HTTP allow-list of exact method+path pairs (`gateway.py`) — every PATCH/PUT/DELETE, comment creation and playbook run is refused before a token is fetched. 4) KQL guard blocks control commands (`.xxx`) and outbound plugins (`externaldata`, `http_request`, `python`, `sql_request`, ...). 5) Azure RBAC: give yourself **Microsoft Sentinel Reader** / **Log Analytics Reader** only. |
| Only these 3 data sources | Allow-list covers only `graph.microsoft.com/v1.0/security/{runHuntingQuery,incidents,alerts_v2}`, `api.loganalytics.io/v1/workspaces/{id}/query` and `Microsoft.SecurityInsights/incidents` (read). |
| Everything is logged | `investigations/<case>/audit.jsonl` gets one entry per request (logged *before* any network I/O), per HTTP call (URL, status, MS request-id, UA, identity), per evidence item (SHA-256), per completion, failure or refusal, and per hypothesis, finding, approval and note. Entries are hash-chained, so `sentinel-harness verify` detects any edit, deletion or reordering, and any evidence file that is altered or planted. |
| You approve hypotheses | Approve, reject, review and conclude exist **only** in the CLI. They need an interactive TTY and a typed confirmation. Approval events are honoured only from the CLI channel: a forged approval written through the MCP channel is ignored on replay. `.claude/settings.json` denies Claude these commands and edits to `investigations/`. |
| Findings backed by log evidence | `record_finding` needs ≥1 citation `{evidence_id, row, fields}`. Every quoted value is compared against the stored, hash-verified evidence row. Any mismatch rejects the finding, and the rejection is logged. Findings attach only to *approved* hypotheses. A `supported`/`refuted` verdict needs findings, and disputed findings can't support one. |
| User-Agent | All harness HTTP traffic and azure-identity token-endpoint calls send a standard Chromium UA (tested). With `broker` mode, Windows makes the token calls. This does not hide activity: Entra sign-in logs still show the app's client ID and your account. |

**Limits.** The approval gate is a process control, not cryptography. Anyone with your OS
account and terminal could approve. The guard and deny rules stop Claude from doing it. They
won't stop a determined local user. ARM `user_impersonation` is not read-only on its own: the
gateway allow-list and your RBAC role are what keep it read-only.

## One-time setup

**Sign-in — pick one** (both sign in *as you*; neither needs you to be an app admin):

- **Option A — no app registration** (use in guest tenants, or whenever you can't register an app).
  You ride a Microsoft first-party public client with your standing SSO.
  - `auth_mode = "azure_cli"`: reuses your `az login` session. Needs the Azure CLI installed.
  - `auth_mode = "browser"` with no `client_id`: the harness opens your browser and signs you in
    through the first-party client directly (no `az`).
  - Leave `client_id` out of `config.toml`. Read-only then rests on the HTTP allow-list + your RBAC.
- **Option B — your own app registration** (tightest; only if you *can* register one).
  Public client, redirect URI `http://localhost` (+ `ms-appx-web://Microsoft.AAD.BrokerPlugin/<client-id>`
  for `broker`). Delegated, admin-consented, **and nothing else**: Graph `ThreatHunting.Read.All`,
  `SecurityIncident.Read.All`, `SecurityAlert.Read.All`, `User.Read`; Log Analytics `Data.Read`;
  Azure Service Management `user_impersonation`. Set `client_id` and `auth_mode = "browser"` (or
  `broker`/`device_code`).

**Both options:**
1. **RBAC**: give *yourself* Microsoft Sentinel Reader (and Log Analytics Reader) on the workspace.
   This is what actually bounds the ARM `user_impersonation` capability.
2. **Install**:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -e ".[broker,dev]"
   Copy-Item config.example.toml config.toml   # then fill in tenant/workspace ids (+ client_id for Option B)
   ```

## Running on an MCP-capable Claude host

This harness is exposed to Claude as a **local stdio MCP server**. Some managed
Claude deployments block local MCP servers by enterprise policy — there, `claude
mcp add` fails with *"not allowed by enterprise policy"* and a project `.mcp.json`
is ignored, so the tools never load. Run it on a host where local MCP servers are
allowed. Nothing in the code is machine-specific; moving it is just copy + install.

1. Copy the whole folder to the other host (or `git clone` if you put it in a repo).
   `config.toml`, `investigations/` and `.harness/` are git-ignored — copy `config.toml`
   separately if you want the same tenants; never copy `.harness/` (sign-in tokens).
2. Create the venv and install, as in setup below.
3. Register the server. Project scope keeps the config in the repo:
   - **Project scope** — the included `.mcp.json` is picked up when you open the folder
     (approve it when prompted). The command path is relative (`.venv/Scripts/...` on
     Windows). On macOS/Linux change it to `.venv/bin/sentinel-harness-mcp`.
   - **User scope** — launched from outside the project dir, so pass the home explicitly:
     ```bash
     claude mcp add sentinel-harness --scope user \
       -e SENTINEL_HARNESS_HOME=/abs/path/to/SentinelHarness -- \
       /abs/path/to/SentinelHarness/.venv/bin/sentinel-harness-mcp
     ```
     (`SENTINEL_HARNESS_HOME` tells the server where `config.toml` and `investigations/`
     live when it isn't started from the project directory.)
4. `claude mcp get sentinel-harness` should report **Connected**. Restart Claude Code
   so a fresh session loads the tools, then `/mcp` lists them.

## Running an investigation

```powershell
.\.venv\Scripts\sentinel-harness init --case INC-4711 --tenant contoso --title "Suspicious OAuth consent"
.\.venv\Scripts\sentinel-harness login           # your SSO, in your browser
```
Open Claude Code in this folder. It picks up `.mcp.json` and asks you to trust the
`sentinel-harness` server. Then work with Claude. As it proposes hypotheses:

```powershell
.\.venv\Scripts\sentinel-harness status                         # hypotheses, findings, citations
.\.venv\Scripts\sentinel-harness approve H-001 --note "go"      # or: reject H-001
.\.venv\Scripts\sentinel-harness review F-003 dispute --note "row is a service account"
.\.venv\Scripts\sentinel-harness conclude H-001 --accept
.\.venv\Scripts\sentinel-harness log --queries                  # what was run, by whom, why
.\.venv\Scripts\sentinel-harness verify                         # audit chain + evidence integrity
.\.venv\Scripts\sentinel-harness report                         # investigations/<case>/report.md
```

## Layout

```
src/sentinel_harness/
  auth.py       delegated SSO sign-in, silent token provider, token scope policy
  gateway.py    read-only HTTP allow-list (the only network egress)
  kql_guard.py  KQL static checks
  service.py    audited query/incident execution → evidence
  audit.py      hash-chained JSONL log + verification
  evidence.py   hashed, read-only result store
  case.py       hypotheses / findings / conclusions (rebuilt from the log), citation verification
  server.py     MCP server (Claude's tools)
  cli.py        analyst CLI (sign-in, approvals, report, verify)
investigations/<case>/  case.json, audit.jsonl, evidence/E-0001.json ..., report.md
```

Tests: `.\.venv\Scripts\python.exe -m pytest -q`
