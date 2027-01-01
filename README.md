<p align="center">
  <img src="assets/logo.png" alt="Switchboard logo" width="128">
</p>

<h1 align="center">Switchboard</h1>

<p align="center">
  <b>Let AI investigate your SIEM and EDR without handing it the keys.</b><br>
  Switchboard sits between an AI agent and the platforms of an incident response case. It holds the credentials, blocks every write,<br>
  enforces time and rate limits, asks you before queries run, and keeps a tamper-evident record of everything the agent did.
</p>

<p align="center">
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-3776ab.svg" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/agent%20access-MCP%20%2B%20web%20API-7057ff.svg" alt="Agent access: MCP and web API">
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/version-0.5.0-c9a45a.svg" alt="Version 0.5.0"></a>
  <img src="https://img.shields.io/badge/status-alpha-orange.svg" alt="Status: alpha">
  <a href="https://github.com/m1tcch/Switchboard/stargazers"><img src="https://img.shields.io/github/stars/m1tcch/Switchboard?style=social" alt="GitHub stars"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#features">Features</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#platforms">Platforms</a> ·
  <a href="#security-model">Security model</a> ·
  <a href="#roadmap">Roadmap</a> ·
  <a href="#contributing">Contributing</a>
</p>

<p align="center">
  <img src="assets/screenshots/dashboard.jpg" alt="Switchboard dashboard: a patch panel per open case, with agent keys plugged into the case and cords to each connection; Wazuh and SecOps carry live traffic, the Kibana connection hangs unplugged because it needs sign-in" width="900">
</p>

<p align="center"><sub>The case in the screenshots is made up, and so is its data.</sub></p>

## Why Switchboard?

- **The agent never sees a credential.** API keys, passwords, session cookies and OAuth tokens live in Switchboard's encrypted store. You enter them in the admin UI, and they are never shown back, not even to you.
- **Read-only, even when the account isn't.** Customers can't always give you a read-only role. Switchboard enforces it anyway: an allow-list of read API calls per platform, plus query checks such as the KQL control-command guard and the Elastic write-API guard. It also tells you when a credential *could* write.
- **You stay in control of the customer's platform.** Every search needs a time range and has a maximum span. Concurrency and rate limits protect production clusters, metered log tiers and API quotas shared with other integrations. Approve each query, approve batches, or let it run on auto.
- **Every claim is backed by evidence.** Each result is stored with a SHA-256 hash. Findings stay in the agent's own report; before it writes one, `check_evidence` confirms every cited value is really in the stored rows, without storing the claim.
- **Everything is logged.** Each case has its own HMAC hash-chained audit log covering who asked, why, what was sent, what came back, and who approved it. `switchboard verify` detects tampering.
- **Fits the way you investigate.** The agent groups its work under hypotheses, phases or systems ("Initial access", "FS02", "CVE abuse"). You review it as a collapsible tree.
- **Works where MCP is blocked.** Agents connect over MCP or over a plain HTTPS/JSON web API with the same tools, checks and audit.
- **Runs where you need it.** On your laptop on 127.0.0.1 by default, in a container, or on a central host with TLS.

## Screenshots

| Approvals | A case and its connections |
|---|---|
| <img src="assets/screenshots/approvals.jpg" alt="Two Splunk queries waiting for approval, with purpose, time range and query text" width="440"> | <img src="assets/screenshots/case.jpg" alt="A case page: the patch panel for the case and its connections with sign-in status" width="440"> |

## Install

You need Python 3.11 or newer.

```sh
git clone https://github.com/m1tcch/Switchboard
cd Switchboard
python -m venv .venv
.venv/Scripts/pip install -e .[dev]        # Linux/macOS: .venv/bin/pip
```

### Or run it in a container

```sh
docker compose build
docker compose run --rm switchboard init --key-file /run/secrets/master_key
docker compose up -d
```

The master key is written to `./secrets/master_key`. Back it up and keep it out of git: without it, stored credentials can't be read. Compose publishes both ports on 127.0.0.1 only, which is why it may serve plain HTTP inside the container.

#### Upgrading in place

```sh
git pull
docker compose up -d --build
```

Everything lives in the `switchboard-data` volume and `./secrets`, so a new image keeps your cases, connections and their sign-ins, agent keys, query history, evidence, audit logs, usage and price settings. On start:

- If the database needs new columns, Switchboard first saves a copy to `/data/backups/`, then upgrades it.
- Approved queries that hadn't started yet run as soon as the server is back. Queries cut off mid-run are marked failed with "interrupted by restart" and can be rerun from the Queries page. Pending approvals stay pending.
- If the master key doesn't match the data, Switchboard refuses to start instead of losing access to the stored sign-ins.

You'll need to sign in to the admin UI again, and a device-code sign-in that was halfway through has to be restarted. Never run `docker compose down -v` or `init` with a new key file on an existing volume: `-v` deletes the data volume.

## Quick start

1. **Set it up:** `switchboard init` creates the data folder, a master key (in the OS keyring) and the admin password.
2. **Start it:** `switchboard serve`. The admin UI is at http://127.0.0.1:8766, and agents connect to port 8765.
3. **Create a case** and choose its approval mode:
   - **manual**: you approve each query;
   - **batch**: you approve the groups of queries the agent submits together;
   - **auto**: queries run straight away, within the limits.
4. **Add a connection**, for example Elastic with config `{"url": "https://kibana.example:5601", "mode": "kibana"}` and sign-in method `api_key`. Enter the credential on the connection page. Switchboard checks it and shows whether it could change data on the platform. Writes are blocked either way.
5. **Create an agent key** on the case's *Agent keys* page. It is shown once, together with an `.mcp.json` snippet (also in [examples/mcp.json](examples/mcp.json)).
6. **Point the agent at it:** set `SWITCHBOARD_AGENT_KEY`, add the snippet to the agent's `.mcp.json`, and give the agent [AGENT.md](AGENT.md) as its instructions.

**No MCP allowed?** The same tools are available over HTTPS:

```sh
curl -s http://127.0.0.1:8765/api/v1 -H "Authorization: Bearer $SWITCHBOARD_AGENT_KEY"          # list tools
curl -s http://127.0.0.1:8765/api/v1/status -H "Authorization: Bearer $SWITCHBOARD_AGENT_KEY" -d '{}'
```

**Real spend instead of estimates.** Claude Code can send its own token and cost counts to Switchboard, which then shows them next to the estimate on the dashboard:

```sh
export CLAUDE_CODE_ENABLE_TELEMETRY=1 OTEL_METRICS_EXPORTER=otlp OTEL_EXPORTER_OTLP_PROTOCOL=http/json
export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:8765
export OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer $SWITCHBOARD_AGENT_KEY"
```

Other agents can call `report_usage` with the token counts from their API responses.

## Features

| Area | What you get |
|---|---|
| **Agent access** | MCP (streamable HTTP) at `/mcp` and a JSON web API at `/api/v1`, with 14 tools: `status`, `query`, `submit_batch`, `get_query`, `list_queries`, `describe`, `lookup`, `create_group`, `list_groups`, `move_query`, `check_evidence`, `add_note`, `hunt_packs`, `report_usage`. One agent key per case. `status` returns hunting examples for every connection, so the agent starts with queries that pass the guards. Large results arrive in pages (500 rows by default, set per case or connection): the agent follows `next_offset`, picks `columns`, or asks for everything with `limit=0`, so nothing is withheld |
| **Sign-in methods** | API key or token, basic, session cookie, OAuth device code (sign in as yourself), OAuth client credentials. The method can differ per connection, because the access you're given won't always be the same |
| **Browser sign-in** | For Kibana, Splunk Web, the Wazuh dashboard and the Velociraptor GUI: click *Sign in with a browser* on the connection page and run the command it shows on your desktop. Chrome opens at the platform with the connection's user agent; you sign in as usual (SSO, MFA), close the window, and the session cookie goes straight to Switchboard through a one-time link valid for 10 minutes. Needs `pip install "switchboard[browser]"` on the desktop, and uses your installed Chrome. When the session expires, do it again |
| **Connection setup** | A form per platform: pick the platform and sign-in method and fill in labelled fields (URL, mode, TLS, timeouts). Query limits and caller headers are form fields too; raw JSON stays available under "Advanced" |
| **Read-only guard** | Per-platform allow-list of HTTP routes and methods, checked before any credential is attached. Query-language guards: KQL control commands and plugins, Elastic write APIs, scripts and ES\|QL commands, SPL limited to a list of read-only commands (so `collect`, `outputlookup`, `sendemail`, `rest`, `map`, `from` and unknown app commands are refused), checked again after Splunk's parser expands macros. Google SecOps: GET-only UDM search and rule listing. Wazuh: GET-only server API routes, and PPL without `ml`, `ad`, `kmeans`, joins, lookups or subqueries. CrowdStrike: NG-SIEM search jobs (never live) and entity reads only. SentinelOne: PowerQuery without `savelookup`, and GET-only console reads (no passphrases, API token details or file fetches). Velociraptor: VQL limited to read plugins and pure functions (no `collect_client`, `hunt`, `execve`, `Artifact.*`, writes or network calls), and GET-only GUI reads |
| **Query controls** | Agent-set time ranges (ISO 8601 or `-24h`/`-7d`), a default range and a maximum span, concurrency and rate limits per customer platform (connections in different cases that reach the same Splunk, workspace or tenant share one limit, at the strictest setting), costly-query detection (for example Sentinel Basic/Auxiliary tables). Each can be set globally, per case or per connection |
| **Approvals** | Manual, batch or auto per case, overridable per connection. One inbox at `/approvals` for every open case, with a count in the top bar. Approve or reject single queries, whole batches or everything in a case, with notes |
| **Reruns** | A failed query can be rerun as-is from its page or in bulk from the history, when the error wasn't the query's fault: timeouts, network errors, a busy platform, a restart, or an expired sign-in once you've signed in again. Query errors such as bad syntax go back to the agent |
| **Hunt packs** | Ready-made hunts for ransomware, business email compromise, OAuth consent abuse and web shells, written for each platform (Sentinel, Splunk, Elastic, Wazuh, CrowdStrike, SentinelOne, SecOps) and checked against the read-only guards. `hunt_packs` hands the agent a hypothesis group and a batch for the case's connections, which it adjusts to the indexes and fields it found and submits with `submit_batch` |
| **Common columns** | Every result gains `sb.time` (UTC ISO 8601), `sb.host` (lower-case short name), `sb.user` and `sb.ip`, copied from each platform's own fields (`_time`, `@timestamp`, `TimeGenerated`, `ComputerName`, `endpoint.name`, `principal.ip`…), so the agent follows `dc01` from Splunk to CrowdStrike to Velociraptor without translating. The platform's fields stay as they were, and the copies can be cited |
| **Evidence** | Every result stored as content-addressed JSON with SHA-256, encrypted at rest with a key per case (AES-256-GCM, key in the secret store). Findings live in the agent's report, not in Switchboard: `check_evidence` verifies the query, row and exact values a claim cites, and logs the check |
| **Audit** | Per-case and server HMAC hash chains. Every tool call, HTTP request, refusal, approval and sign-in is recorded. `switchboard verify` checks them |
| **Investigation tree** | Nested groups (hypothesis, phase, system, topic) holding queries and notes. Rename, move, merge, and set hypothesis status |
| **Dashboards** | Updates itself every 10 seconds. Success rate, query time (median and p95), volume, what needs you (approvals, connections to sign in to, failures you can rerun), a patch-panel view per open case showing which agents and connections are plugged in and which lines carry traffic right now, a case overview and recent queries. Charts: queries over time, outcome by platform, cumulative cost, cost by model and by agent key, rows by connection, all with a table view |
| **Cost estimates** | Priced at the model the agent reports (`status(model=…)`, an `X-Switchboard-Model` header, or the model set on its key), with built-in list prices (including cache reads) for Claude, OpenAI GPT, Google Gemini, xAI Grok, DeepSeek, Z.ai GLM, Moonshot Kimi, Mistral and Qwen, which you can edit in Settings and add to. Vendor prefixes such as `openrouter/…` are ignored when matching. On an existing install, click "Add back the built-in prices" in Settings to get the new vendors; your own rows are kept. Three parts: results the agent read, calls it wrote, and context re-read on later turns. Estimates only: Switchboard can't see the agent's own reasoning or other tools |
| **Caller identity** | Configurable User-Agent (Chrome by default), client hints and extra headers per connection |
| **Case markings** | Optional TLP (FIRST TLP 2.0: CLEAR, GREEN, AMBER, AMBER+STRICT, RED), a legal privilege flag and the client's primary country, set when the case is created or later. Shown on the case pages and in exports, and returned to the agent in `status` with a handling note, so its report carries the right markings. They label; they don't block anything |
| **Case lifecycle** | Closing a case deletes every sign-in it stored and revokes its agent keys, then lists what the customer should revoke on their side. A case can carry an expiry date and closes itself the same way when it passes |
| **Export** | Per-case zip: audit log, evidence files, queries CSV, notes, groups, findings recorded by older versions, and the audit head hash. A manifest lists every file's SHA-256 and is signed with the server's Ed25519 key; set `SWITCHBOARD_TSA_URL` to add an RFC 3161 trusted timestamp (only the hash is sent). `switchboard verify-export FILE` checks it. After a case closes: export, then purge its stored results and their key |

## Platforms

| Platform | Status | Sign-in methods |
|---|---|---|
| Elastic / Kibana | ✅ built | API key, basic, session cookie (Kibana `sid`), cookie sign-in confirmed on a real instance. Query DSL, ES\|QL, EQL (including sequences) and counts |
| Microsoft Sentinel / Log Analytics / Defender XDR | ✅ built | OAuth device code, OAuth client credentials |
| Splunk | ✅ built | token, basic (session key), Splunk Web session cookie |
| CrowdStrike Falcon | ✅ built | OAuth API client (all clouds incl. GovCloud). NG-SIEM CQL search jobs (Event Search and the NG-SIEM views), plus alert, host and case lookups |
| SentinelOne | ✅ built | API token, console login. PowerQuery through the Long Running Query API (Deep Visibility retires 2027-02-15), plus threat, agent, alert and activity lookups |
| Wazuh | ✅ built | indexer basic, Wazuh dashboard login or session cookie; server API user for agent inventory, SCA, FIM, rules and MITRE lookups. Query DSL, PPL and counts over `wazuh-alerts-*` |
| Google SecOps | ✅ built | service account key, your own gcloud sign-in (refreshes itself), pasted access token. Chronicle API or the legacy Backstory API |
| Velociraptor | ✅ built | API client config (gRPC, mTLS) for server-side VQL over collected data; GUI basic or SSO cookie for client, flow, hunt and result lookups. No collections |

> ⚠️ Elastic with a session cookie has been used against a real instance. Everything else is tested against simulated APIs built from vendor documentation, so expect fixes on first contact.

## Security model

- **Two listeners.** The agent port (8765) accepts only agent keys. The admin port (8766) accepts only the admin session. An agent key never opens the admin UI, and credentials are never sent to the agent.
- **Loopback by default.** Any other bind address requires TLS. Host headers other than loopback are refused unless listed in `SWITCHBOARD_ALLOWED_HOSTS`, which protects against DNS rebinding.
- **Results are untrusted data.** Logs contain attacker-written text. Results are marked as such for the agent and are never rendered as HTML.
- **Know the limits.** If the agent has a shell on the machine running Switchboard, as the same OS user, it can read Switchboard's files. Run Switchboard in a container or as a separate user. Customer data still reaches the model provider, so the engagement contract must cover that.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SWITCHBOARD_HOME` | `data` | Data folder (database, audit logs, evidence) |
| `SWITCHBOARD_BIND` | `127.0.0.1` | Listen address for both ports |
| `SWITCHBOARD_MCP_PORT` / `SWITCHBOARD_ADMIN_PORT` | `8765` / `8766` | Ports |
| `SWITCHBOARD_TLS_CERT` / `SWITCHBOARD_TLS_KEY` | none | TLS; required off loopback |
| `SWITCHBOARD_ALLOWED_HOSTS` | loopback only | Extra Host header values to accept (central hosting) |
| `SWITCHBOARD_MASTER_KEY` / `SWITCHBOARD_MASTER_KEY_FILE` | OS keyring | Master key source |
| `SWITCHBOARD_TSA_URL` | none | RFC 3161 timestamp authority for exports, for example `http://timestamp.digicert.com` or `https://freetsa.org/tsr`. Only the manifest hash is sent |
| `SWITCHBOARD_ALLOW_PLAINTEXT_IN_CONTAINER` | off | Allow plain HTTP off loopback (containers with ports bound to 127.0.0.1) |

Time policy defaults: a 24 h range when the agent sets none, 30 days maximum, 2 concurrent queries and 30 queries a minute per customer platform. You can change them in Settings, per case, or per connection. Rows and result size are not capped; results are paged.

**Commands:** `switchboard init [--key-file PATH]` · `serve [--check-only]` · `set-admin-password` · `verify [--case ID]` (exit code 2 if tampered) · `verify-export FILE [--fingerprint HEX]` · `create-agent-key --case ID --label NAME` · `browser-login LINK` (on your desktop)

## Roadmap

- **Later:**
  - named analyst accounts and SSO for Switchboard itself;
  - per-case isolation on a shared server;
  - relaying platform traffic through the analyst's own browser;
  - human-driven EDR collection actions.

The full design is in [docs/superpowers/specs/2026-12-31-switchboard-design.md](docs/superpowers/specs/2026-12-31-switchboard-design.md).

## Project status

Alpha, version 0.5.0. What changed in each version is in [CHANGELOG.md](CHANGELOG.md); the version also shows in the admin UI header. 420+ tests, and a local smoke test of the whole flow:

- the UI, a credential check against an unreachable host, an agent key used over both MCP and the web API;
- approve, run and audit, plus a refused write attempt;
- the dashboards.

Not yet tested: the Docker image, TLS serving, the Sentinel device-code sign-in against Microsoft, any real Sentinel, Splunk, Google SecOps, Wazuh, CrowdStrike, SentinelOne or Velociraptor instance, Elastic sign-in methods other than the session cookie, and the browser sign-in helper with a real browser.

`legacy/` holds the two earlier single-platform harnesses (Sentinel, Elastic) that the connectors were ported from.

## Contributing

Issues and pull requests are welcome. Before opening a PR:

```sh
.venv/Scripts/python.exe -m pytest -q
```

A new platform is one connector module in `src/switchboard/connectors/`. It defines:

- its sign-in methods;
- an allow-list of read-only routes;
- query checks;
- a credential probe;
- a query runner.

It also comes with tests against a simulated API. Changes to an allow-list or query guard need a test showing what they let through and what they refuse.

## License

[MIT](LICENSE)
