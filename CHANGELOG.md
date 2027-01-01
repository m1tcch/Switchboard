# Changelog

Versions follow `0.MINOR.PATCH` while Switchboard is in alpha: a new minor version for new features (a platform, a tool, a page), a patch version for fixes and small additions. The version lives in `src/switchboard/__init__.py`; the README badge and this file must match it (a test checks).

## [0.5.0] - 2027-01-01

- CrowdStrike Falcon connector: NG-SIEM CQL search jobs (never live, always stopped after), alert, host and case lookups, OAuth API client sign-in for every cloud including GovCloud, and the Falcon rate-limit wait honoured.
- SentinelOne connector: PowerQuery through the Long Running Query API (the routing tag echoed, every query finished), threat, agent, alert and activity lookups, API token or console login. `savelookup` and sensitive reads are refused.
- Velociraptor connector: server-side VQL over collected data through the gRPC API (mTLS API client config), checked against a read-only list of plugins and functions, with every call audited; or GUI sign-in (basic or SSO cookie) for client, flow, hunt and result lookups. Collections stay human-driven.
- Case lifecycle: closing a case deletes its stored sign-ins and agent keys and lists what to revoke on the customer's side; a case can close itself on a set date.
- Evidence custody: stored results are encrypted per case; exports are signed (Ed25519), can carry an RFC 3161 timestamp (`SWITCHBOARD_TSA_URL`), and are checked with `switchboard verify-export`; a closed, exported case's results can be purged.
- Concurrency and rate limits apply per customer platform, shared by every connection and case pointed at it.
- Optional case markings: TLP, legal privilege and client country, shown in the UI and exports and passed to the agent as a handling note.
- Large results arrive in pages (500 rows by default); `get_query` takes `columns`, and `limit: 0` returns everything.
- Every result gains `sb.time` (UTC), `sb.host`, `sb.user` and `sb.ip`, copied from each platform's own fields.
- Reported token usage: Claude Code's telemetry (OTLP JSON at `/v1/metrics`) or the new `report_usage` tool, shown next to the estimate on the dashboard.
- Hunt packs (`hunt_packs` tool): ransomware, business email compromise, OAuth consent abuse and web shells, per platform.
- Browser sign-in helper: *Sign in with a browser* on a connection page, then `switchboard browser-login LINK` on the desktop (`pip install "switchboard[browser]"`).
- AGENT.md updated: `check_evidence` in place of the removed `record_finding`.
- New dependency: `grpcio` (Velociraptor). Optional: `playwright` for the browser helper. Database schema version 2: the database is backed up before the upgrade.

## [0.4.2] - 2027-01-01

- Query lists (dashboard, case history, approvals, query page) show which agent key ran each query.
- Cumulative cost chart: quiet hours stay flat instead of being skipped, a single point no longer sits on the axis labels, the end value isn't printed twice, and spend under $0.10 shows to four decimals instead of $0.00.
- Wazuh: platform errors say "Wazuh indexer" instead of "Elastic", and dashboard mode pointed at the indexer port (9200) is refused with a hint to pick indexer mode.
- The dashboard's number strip no longer shows a grey block when its last row isn't full.

## [0.4.1] - 2027-01-01

- Version number shown in the admin UI header, recorded in the audit log when the server starts, and tracked in this changelog and the README.

## [0.4.0] - 2027-01-01 · [#5](https://github.com/m1tcch/Switchboard/pull/5)

- Wazuh connector: Query DSL, PPL and counts over `wazuh-alerts-*`; indexer or Wazuh dashboard sign-in; server API lookups for agent inventory, SCA, FIM, rules and MITRE.
- Elastic: EQL (including sequences) and a data stream listing.
- `status` returns hunting examples per connection.
- Findings stay in the agent's report: `record_finding` is replaced by `check_evidence`, which verifies citations without storing them. Findings pages removed.
- Model prices for OpenAI, Gemini, Grok, DeepSeek, GLM, Kimi, Mistral and Qwen, with cache-read prices.
- Admin UI redesign, with a patch-panel view of each case's agents and connections.

## [0.3.0] - 2026-12-31 · [#4](https://github.com/m1tcch/Switchboard/pull/4)

- Google SecOps connector (Chronicle and Backstory APIs).
- Failures classified by cause; reruns offered only when the query wasn't at fault, with backoff on rate limits.
- In-place container upgrades: database backup before schema changes, master key check at start, approved queries resume after a restart.

## [0.2.0] - 2026-12-31 · [#3](https://github.com/m1tcch/Switchboard/pull/3)

- Splunk connector (REST API and Splunk Web session).
- Guided connection setup forms instead of JSON.
- Cost priced at the model the agent reports; cost split into results read, calls written and context re-reads.
- Reruns of failed queries, one approvals inbox across cases, and a dashboard that updates itself.

## [0.1.1] - 2026-12-31 · [#2](https://github.com/m1tcch/Switchboard/pull/2)

- New logo in the README, favicons and the admin UI.

## [0.1.0] - 2026-12-31 · [#1](https://github.com/m1tcch/Switchboard/pull/1)

- Core broker: read-only guards, time and rate limits, approvals, evidence store, hash-chained audit logs, encrypted credential store.
- Elastic/Kibana and Microsoft Sentinel connectors.
- Agent access over MCP and a JSON web API; admin UI with dashboards; Docker image.
