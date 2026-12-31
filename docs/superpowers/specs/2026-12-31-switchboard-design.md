# Switchboard — design

Status: **approved** by the user · 2026-12-31

**Decided with the user:** approach A (one service, run as a server/container, agent connects with a key,
localhost default). One analyst on localhost for v1. Several sign-in methods per platform, including the
regular user login flow. Captured browser sessions are reused from the server (no relay yet). Read-only is
enforced by Switchboard even when the credential could write. Query controls: time bounds, max range,
concurrency, approval modes manual / batch / auto. The agent sets each query's time range (defaults apply only when it doesn't). No row/size cap on results returned to the agent. No case budget for now. Caller identity configurable, Chromium
default. EDRs query-only; collections later and human-driven. Queries and result metadata live in
Switchboard; full results are stored as evidence and every finding cites them. The agent groups queries under
collapsible hypotheses / phases / systems. No test instances available.

## 1. Intent

Incident responders want an AI agent (Claude) to speed up investigations across the customer's SIEM and EDR
platforms, **without the agent ever holding credentials or talking to a platform directly**. Switchboard is
a server that sits between the agent and the platforms. It holds the credentials, brokers every query, makes
everything read-only, logs all of it, and shows the analyst what is happening.

The access we get differs per engagement: an API key at one customer, only an SSO console login at the next.
So every platform connector supports several ways to sign in, **including the normal login flow a regular
user would go through**.

## 2. Goals, non-goals, anti-goals

**Goals (v1)**
- One server (Docker container or plain Python process) that the agent reaches over MCP (Streamable HTTP)
  with an **agent key**. It binds to localhost by default and can be hosted centrally.
- A web UI for the analyst: cases, connections, credentials (write-only), agent keys, query approval,
  activity log, query history, dashboards.
- Connectors for: **Microsoft Sentinel / Log Analytics / Defender XDR**, **Elastic / Kibana**, **Splunk**,
  **SentinelOne**, **CrowdStrike Falcon**, **Google SecOps (Chronicle)**, **Velociraptor**.
- Several sign-in methods per platform (section 6), including interactive browser login as a regular user.
- **Read-only by default, enforced by Switchboard** whatever the credential's privileges on the platform.
- **Query controls**: required time bounds (set by the agent per query, default injected when absent),
  maximum time range, concurrency and rate limits, and approval modes **manual / batch / auto**.
- Configurable caller identity (User-Agent and client hints) per connection. The default is the existing
  Chromium UA.
- Every action logged: tamper-evident audit chain plus a queryable history per case and platform.
- Dashboards: queries per platform/connection, count over time, data volume, success/failure/refused/pending,
  and estimated tokens and cost per agent key.

**Non-goals (v1, roadmap)**
- Any modifying or response action: containment, RTR / remote shell, endpoint collections, hunts, comments,
  status changes, playbooks. EDR collection comes later and stays human-driven.
- Multi-user login for Switchboard itself (OIDC/SSO, roles). v1 is **one analyst on localhost** with a single
  local admin account; the data model is already case-scoped so users can be added later.
- Relaying browser-session traffic through the analyst's PC (needed where a platform pins sessions to an IP or
  browser fingerprint). v1 reuses captured sessions from the server, which is the analyst's own machine on
  localhost.
- Evidence encryption at rest and retention/purge rules (v1 is localhost, single analyst).
- Redaction / PII masking of results (v1.1).
- Ingesting the agent's real token telemetry via OTLP (v1.1). v1 shows estimates.
- Importing case data from the old harnesses (they stay as read-only archives).

**Anti-goals (a failure even if everything else works)**
- The agent can obtain secret material in any form (token, cookie, key, password), or any network path to
  a platform that does not go through Switchboard.
- A platform request is sent without being logged first.
- Auto mode bypasses the guard or the policy limits.
- A log/event search reaches a platform with no time bound. Each connector tags its calls as `search`
  (time-bounded: KQL, SPL, ES|QL/DSL search, CQL, UDM, PowerQuery, VQL over event/flow results) or `lookup`
  (metadata and single-object reads: describe, field caps, indices, get incident/alert/host, VQL `clients()`,
  artifact definitions). Only `search` calls must carry a time bound. *(Builder's call.)*

## 3. Constraints and accepted risks

- **Host shell**: if the agent has a shell on the machine running Switchboard as the same OS user, it can
  read the data directory. That is accepted for localhost use. Running in a container or on a central host is
  the supported way to separate them. The secrets store is encrypted with a master key held outside the data
  volume (env var / Docker secret / OS keyring), so a copy of the data directory alone is not enough.
- **Read-only guard without platform privileges**: when the customer can't give us a read-only role,
  Switchboard's guard is the only control. The connection is flagged "write-capable credential" in the UI and
  the audit log, and is still usable.
- **Session/cookie and browser-login access** often uses the console's internal, undocumented APIs. It can
  break when the vendor updates its UI and may need the customer's explicit authorization. Connectors label
  these methods **best effort**.
- **No test instances are available.** Every connector is built against vendor API docs and tested with mock
  platforms. Documented methods (API key/token, OAuth client, device code, service account, mTLS cert) are the
  primary, tested path. `browser_login` / `session_cookie` are built generically (the helper captures the
  session; the connector says which cookies/headers to send). Per platform they are marked **unverified**
  until tried against a real console.
- **Customer data reaches the model provider.** The engagement's contract must cover this. Full results go to
  the agent (no cap, by decision) and are also stored server-side as evidence.
- **Prompt injection from log content** (attacker-controlled command lines, URLs, subjects). Results are
  returned wrapped as untrusted data. Docs recommend running the agent with only Switchboard's tools.
- Python ≥ 3.11, Windows host + Linux container both supported. Reuse the two harnesses' code and their
  dependencies (`mcp`, `httpx`, `requests`, `azure-identity`, `keyring`).

## 4. Approaches considered

| | Approach | Trade-off |
|---|---|---|
| **A (chosen)** | One new service built from the two harnesses: a shared core plus one connector per platform | Rework up front. One log, one credential store, one dashboard. A new platform is one connector + tests |
| B | Thin proxy in front of seven separate harnesses | Less rework today. Seven copies of the core and seven credential stores; central UI and case isolation get hard |
| C | MCP gateway in front of vendor MCP servers | Least code. Vendor servers include write actions and handle auth themselves, so read-only and per-case logging sit in code we don't control; half the platforms still need custom work |

Picked by the user: A, run as a server/container, agent connects with a key.

## 5. Architecture

```
 Claude / agent ──MCP over HTTP (agent key)──► :8765 /mcp ─┐
                                                            │      ┌──────────── Switchboard core ────────────┐
 Analyst browser ──admin session (password)──► :8766 /ui ──┼────► │ case resolver → approval queue → policy   │
                                                            │      │ → query guard → gateway (only egress)     │──► platforms
 Login helper (analyst PC) ──enrol code──────► :8766 /api ─┘      │ audit chain · evidence store · metrics    │
                                                                   │ encrypted secret store                    │
                                                                   └───────────────────────────────────────────┘
                                                                       data volume: switchboard.db, audit/, evidence/
```

- **Two listeners.** Agent MCP on one port and admin UI/API on another. An agent key is never accepted on
  the admin listener. Both bind to `127.0.0.1` by default. Binding elsewhere requires TLS (built-in cert or a
  reverse proxy, config flag).
- **One process.** Starlette app (already a dependency of `mcp`) served by uvicorn. FastMCP's streamable-HTTP
  app is mounted for `/mcp`. UI is server-rendered Jinja2 templates with small vanilla JS and a vendored chart
  library. No front-end build step.
- **Storage.** SQLite (`switchboard.db`) for cases, connections, agent keys, query records, approvals,
  metrics. Per-case audit chain as JSONL (the HMAC chain from ElasticHarness) plus one server-level chain for
  config/admin events. Evidence files are content-addressed (SHA-256), read-only, referenced from the query
  record.
- **Secrets.** One encrypted store (AES-GCM via `cryptography`, new dependency) inside the DB. Master key
  from `SWITCHBOARD_MASTER_KEY` / Docker secret file / OS keyring on a Windows host. Credential fields are
  **write-only** in every API: you can replace or delete, never read back. Secrets never appear in logs,
  evidence or tool output.

### Data model (core tables)

- `case` — id, title, approval_mode, policy overrides, created/closed.
- `connection` — case_id, platform, name, base_url/region, auth_method, caller_identity (UA + headers),
  policy overrides, capability probe result, status (`ok` / `needs_reauth` / `error`).
- `credential` — connection_id, method, encrypted blob, expires_at, obtained_by, obtained_at.
- `agent_key` — sha256(key), label, case_id (**one key ⇒ one case**), created, expires, revoked.
- `query` — id (`Q-000123`), case, connection, agent_key, tool, language, query text, purpose, time_from/to,
  batch_id, approval state + approver, status (`pending_approval` / `queued` / `running` / `succeeded` /
  `failed` / `refused` / `cancelled`), refusal reason, http calls, rows, bytes, est_tokens, duration,
  evidence_sha256, platform cost stats where the platform reports them.
- `batch` — id, case, queries, state, approver.
- `group` — id, case, kind, name, description, parent_id, status (open / supported / refuted /
  inconclusive for hypotheses). `query.group_id` and `batch.group_id` reference it.
- Finding and note records (section 9), each with a group.

Every row that the agent can influence carries `case_id`, and every read is filtered by the case the agent
key is bound to. That is what multi-case isolation builds on later.

## 6. Connectors

Each connector is one module that declares:

1. **Auth methods** it supports and how to turn each into request auth (headers / cookies / client cert),
   including refresh and expiry detection (→ connection `needs_reauth`).
2. **Route allow-list**: exact (method, host-pattern, path-pattern) pairs. The gateway refuses everything
   else **before** attaching credentials. Lifted from `gateway.py` / `guard.py`.
3. **Query guard** for its language (allow-list based where the language is rich).
4. **Time-bound handling**: extract the query's time range, reject if missing or longer than the maximum,
   or inject the default range.
5. **Capability probe** at sign-in: "could this credential write?" Result stored and shown.
6. **Runner**: synchronous or `submit → poll → fetch` for async search jobs, with cancel.
7. **Result normaliser** to rows + columns, for evidence, agent results and citations.
8. **Platform tools** beyond the generic query (list indices/tables/fields, incidents, alerts, hosts).

### Sign-in method types (shared)

| Method | What the analyst does | Notes |
|---|---|---|
| `api_key` / `token` | Paste in UI | Simplest; least-privilege if the customer can mint one |
| `basic` | Username + password in UI | Exchanged for a session/token where the platform allows; password kept only if required |
| `oauth_client` | Client id + secret / cert | CrowdStrike API clients, Entra service principals |
| `oauth_device` | UI shows a code; analyst signs in in any browser (SSO, MFA) | Works from a container / central host |
| `browser_login` | **Regular user login**: login helper opens a real Chromium window, analyst signs in normally (SSO/MFA), helper captures the session and sends it to Switchboard | Best effort (internal APIs). UA and client hints sent later must match the browser that captured the session |
| `session_cookie` | Paste cookie/token from an existing browser session | Fallback for `browser_login` |
| `mtls_cert` | Upload API client config (cert + key + CA) | Velociraptor |
| `service_account` | Upload JSON key | Google SecOps, if org policy allows keys |

**Login helper** (`switchboard-login`): a small CLI shipped with Switchboard that runs on the analyst's
machine (Playwright Chromium, persistent profile per connection). The UI shows a one-time enrolment code; the
helper opens the platform's login page, waits until the analyst has signed in, collects the cookies/tokens
for the connector's declared domains, and posts them to the admin API with the code. On localhost the UI can
launch it directly. The agent has no access to it.

### Platform matrix (v1)

Items marked *(verify)* must be confirmed against current vendor docs when building that connector.

| Platform | Sign-in methods | Query surface | Guard / allow-list highlights |
|---|---|---|---|
| **Sentinel / Log Analytics / Defender XDR** | `oauth_device` (delegated, first-party or own app), `oauth_client` (service principal, new), `browser_login` (auth-code via helper) | KQL: Log Analytics query API, Graph `runHuntingQuery`; Sentinel + Defender incidents/alerts (GET) | Existing `gateway.ALLOWED_ROUTES` + `kql_guard`. `azure_cli` and Windows broker modes only work when Switchboard runs on the host, not in a container. Tables on **Basic/Auxiliary** plans (billed per GB scanned) always need approval *(verify detection via ARM tables API)* |
| **Elastic / Kibana** | `api_key`, `basic` (→ OAuth2 token), `session_cookie`, `browser_login` (SAML Kibana) | Query DSL, ES\|QL, `_count`, field caps, `_cat/indices`, via ES direct or Kibana console proxy | Existing `guard.py` allow-list + `_has_privileges` probe |
| **Splunk (Enterprise / Cloud)** | `token` (Bearer), `basic` (→ session key), `browser_login` / `session_cookie` (Splunk Web session + CSRF, using Splunk Web's REST proxy when port 8089 is closed *(verify)*) | SPL via `search/jobs` (create → poll → results), `search/jobs/export`, index/sourcetype metadata | **SPL command allow-list** (search, stats, table, eval, where, rex, …). Refuse `rest`, `outputlookup`, `outputcsv`, `collect`, `tscollect`, `mcollect`, `sendemail`, `sendalert`, `delete`, `script`/`run`, `map`, `dbxquery`, `savedsearch`. **Macros**: expand via the macros endpoint and guard the expanded text, or refuse. Require `earliest`/`latest` |
| **SentinelOne** | `api_key` (ApiToken), `browser_login` / `session_cookie` (console session) | Deep Visibility / Singularity Data Lake PowerQuery (async) *(verify current endpoints)*; GET threats, alerts, agents | Allow only GET read endpoints and the query-create/status/results POSTs. Refuse agent actions, threat mitigation, remote scripts / RemoteOps, isolation, settings |
| **CrowdStrike Falcon** | `oauth_client` (API client with read scopes), `browser_login` / `session_cookie` (console, best effort) | NG-SIEM / LogScale CQL query jobs; Falcon read APIs (alerts, incidents, hosts) | Per-cloud base URL (us-1/us-2/eu-1/gov). Refuse all RTR, device actions/containment, policy changes. Honour `X-RateLimit-*` headers; the API limit is shared with the customer's integrations |
| **Google SecOps (Chronicle)** | `service_account`, `oauth_device` or auth-code via helper (user sign-in), `token` (pasted access token), `browser_login` (best effort) | UDM search, raw log search, alerts/detections list *(verify: legacy Backstory vs Chronicle API, regional endpoints)* | Allow-list search/list endpoints only. Refuse retrohunts, rule create/edit, reference-list changes (they create server-side objects). Respect per-tenant search quotas |
| **Velociraptor** | `mtls_cert` (API client config, ideally `reader` role), `browser_login` / `basic` (GUI session + CSRF) *(verify GUI API usable with session)* | VQL server-side over **existing** data: clients, flows, collection/hunt results, artifact definitions | **VQL plugin/function allow-list**. Refuse `collect_client`, `hunt*`, `execve`, any `*_delete`, `*_set`, `artifact_set`, `user_*`, `upload`, `http_client`, file writes. Collections are out of scope (roadmap, human-driven) |

## 7. Query controls

**Order of checks for every query** (each check that fails is logged as `refused` with its reason):

1. Agent key valid, not revoked, bound to the case; connection belongs to that case and is `ok`.
2. Connector query guard (language and route allow-list).
3. Policy: time bound present (the agent's `time_from`/`time_to`, or the default injected), range ≤ max.
4. Approval mode (below).
5. Concurrency/rate limit per connection (queued, not refused).
6. Gateway: route allow-list again at the HTTP layer, then credentials attached, then sent.

The audit record for the query is written **before** step 6 sends anything.

**Policy defaults** (global → case → connection overrides, editable in UI): default range 24h, max range 30d,
concurrency 2 per connection, rate 30 queries/min per connection. No cap on rows or bytes returned, no case
budget (both by decision; can be added later as policy fields). Note: the agent client may truncate very large
tool results on its side (Claude Code limits MCP output size, `MAX_MCP_OUTPUT_TOKENS`), so `get_query` paging
stays available as a fallback.

**Approval modes** (per case, overridable per connection):

- **manual**: every query waits in the UI approval queue. The tool returns `pending_approval` + query id. The
  agent calls `get_query` to collect the result once approved.
- **batch**: the agent submits several queries with one purpose via `submit_batch`. The analyst approves or
  rejects the batch (or individual items) in one go. Single queries in batch mode go through as a batch of one.
- **auto**: queries run immediately within policy.

Some queries always need approval whatever the mode: anything a connector marks as costly (Sentinel
Basic/Auxiliary tables, SecOps queries over a size threshold).
Approve/reject is only possible from the admin UI, never from the agent listener.

## 8. Caller identity

Per-connection setting: User-Agent, `sec-ch-ua*` client hints, optional extra fixed headers (allow-listed
names only, never `Authorization`/`Cookie`). The default is the Chromium UA already in the harnesses
(`useragent.py`). Every HTTP call logs the identity it sent. For `browser_login` sessions, the UI warns if the
configured UA differs from the browser that captured the session.

## 9. MCP tools (agent surface)

Kept small, because every tool description costs tokens on every agent turn:

- `status` — case, connections (platform, name, status, auth method, write-capable flag), approval mode,
  policy limits.
- `query(connection, query, purpose, time_from?, time_to?, options?, group_id?)` — one generic tool. The
  connector validates `options` (index, workspace, repo, etc.). Returns a result preview or
  `pending_approval` / `running` + query id.
- `submit_batch(purpose, queries[], group_id?)` — for batch mode.
- `get_query(query_id, offset?, limit?)` — status, plus result pages from evidence.
- `list_queries(filters)` — this case's history.
- `describe(connection, what)` — discovery: tables/indices/fields/sourcetypes/artifacts, per connector.
- `list_incidents` / `get_incident` / `list_alerts` — where the platform has them, as connector tools.
- `create_group(kind, name, description, parent_id?)`, `list_groups`, `move_query(query_id, group_id)`.
- `record_finding(group_id, statement, citations[])` (citations checked against stored evidence, logic from
  both harnesses), `add_note(text, group_id?)`.

### Query groups

The agent organises its work into **groups**, shown in the UI as a collapsible tree per case. A group has a
`kind` (`hypothesis`, `phase`, `system`, `topic`; free text allowed), a name (e.g. "Initial access",
"SystemA", "CVE-2024-xxxx abuse") and an optional parent, so groups can nest (phase → system → hypothesis).
Queries, batches, findings and notes attach to a group; ungrouped items sit under "Unsorted". The analyst can
rename, merge and move groups in the UI. Every group change is audited. Dashboards and history filter by group.

**Findings must cite evidence.** Results go back to the agent for analysis, and every claim or finding has to
cite stored evidence (`query_id`, row, exact values), which Switchboard checks. Finding confirmation happens
in the UI. A group of kind `hypothesis` can be closed by the analyst as supported / refuted / inconclusive.
Queries are not gated on an approved hypothesis. The query approval modes are the control. *(My call.)*

Every result is wrapped as untrusted data and carries `query_id`, `evidence_sha256`, row counts, truncation
info and `est_tokens`.

**Web API fallback (added during build, at the user's request).** Where an organisation's policy blocks MCP,
the same tools are offered as plain HTTPS/JSON on the agent port: `GET /api/v1` lists the tools and their
arguments, `POST /api/v1/<tool>` takes the arguments as a JSON object. Same agent key, same checks, approvals,
limits and audit (records carry `via: rest`). An agent with a shell or a web-fetch tool can use it with `curl`.

## 10. Logging, history and integrity

- Logged events: every MCP request (tool, args, agent key label, case), every refusal (with which check),
  every approval decision, every HTTP call (route, status, duration, platform request id, caller identity),
  every evidence write (SHA-256), every sign-in / re-auth / probe, every config change (field names, never
  secret values), every admin login.
- Per-case audit chain (HMAC-SHA256, key in the secret store) plus a server chain. `verify` from the UI and a
  CLI shows the head hash, and exports include it so it can be anchored in case notes.
- SQLite query table = the queryable history (per platform, per connection, per case, per agent key). The
  audit chain is the authority. On start-up the DB is checked against the chain head.

## 11. Dashboards (UI)

Filter by case, connection, group, agent key, time range:
- Queries over time, stacked by status (succeeded / failed / refused / pending).
- Queries and data volume (rows, bytes) per platform and connection.
- Success vs failure vs refused, with the top refusal and error reasons.
- Estimated tokens and cost per agent key and per case. Estimate = tool-response characters ÷ 4 (labelled
  as an estimate and a lower bound, because the agent re-reads earlier results every turn), priced from an
  editable model price table. v1.1: real figures from the agent's OpenTelemetry export.
- Live activity feed. Query detail page: text, purpose, checks passed, approvals, HTTP calls, evidence hash,
  result preview.

## 12. Repository layout (proposed)

```
switchboard/
  core/       config, db, secrets, audit, evidence, policy, approvals, gateway, metrics, case/findings
  connectors/ sentinel, elastic, splunk, sentinelone, crowdstrike, secops, velociraptor  (+ base protocol)
  mcp_app.py  agent listener
  web/        admin listener: routes, templates, static
  login_helper/  switchboard-login CLI
  cli.py      admin CLI: init, create-admin, verify, export
tests/        per-connector guard + allow-list tests with mock platforms, core tests
Dockerfile, docker-compose.yml
```

The two existing harnesses are archived under `legacy/` once their connectors pass their old tests.

## 13. Delivery order

1. **Core + Sentinel + Elastic**: core, both listeners, agent keys, admin login, secret store, policy,
   approvals (all three modes), audit, evidence, query groups, findings, history, basic dashboards. Port the two harnesses' guards
   and tests.
2. **Splunk, CrowdStrike, SentinelOne** connectors, plus the login helper.
3. **Google SecOps, Velociraptor** connectors.
4. Dashboard polish, OTLP token ingestion, redaction.
5. Roadmap: Switchboard multi-user auth (OIDC) and roles, per-user case access, human-driven EDR collections.

## 14. Left to the builder

- Exact SPL / VQL / KQL allow-lists (start strict; widen with tests).
- Token-estimate formula refinements, chart library choice, UI styling.
- Polling intervals and timeouts per async connector.
- Whether evidence is stored as JSON or JSONL per query.
- TLS cert handling details for non-localhost binding.
