# Switchboard

Switchboard sits between an AI agent (for example Claude Code) and the SIEM/EDR platforms of a cyber incident
response case. The agent asks Switchboard to run queries. Switchboard holds the credentials, enforces
read-only access, applies time and rate limits, asks the analyst for approval when the case requires it, stores
every result as hashed evidence, and writes every action to a tamper-evident audit log. The agent never sees a
credential and never talks to a platform directly.

Design: [docs/superpowers/specs/2026-12-31-switchboard-design.md](docs/superpowers/specs/2026-12-31-switchboard-design.md).
Rules for the agent: [AGENT.md](AGENT.md).

## What works today (v0.1)

| Platform | Status | Sign-in methods |
|---|---|---|
| Elastic / Kibana | built, tested against simulated APIs | API key, basic, session cookie (Kibana `sid`) |
| Microsoft Sentinel / Log Analytics / Defender XDR | built, tested against simulated APIs | device code (as the analyst), client credentials |
| Splunk, CrowdStrike, SentinelOne | planned (Plan 2), with the browser login helper | |
| Google SecOps, Velociraptor | planned (Plan 3) | |

No connector has been run against a real platform yet: no test instances were available. Expect fixes on
first contact, especially for session-cookie sign-in.

## How it fits together

- **Agent port 8765**: MCP at `/mcp`, and the same tools as a plain web API at `/api/v1` for organisations
  that block MCP. Both need an agent key (`Authorization: Bearer sbk_…`). A key belongs to exactly one case.
- **Admin port 8766**: the web UI for you, the analyst. Cases, connections, credentials (write-only: never
  shown back), agent keys, approvals, query history grouped by hypothesis/phase/system, findings, audit log,
  dashboards, export.
- Both listen on 127.0.0.1 by default. Any other address needs TLS.
- Data lives in `SWITCHBOARD_HOME` (default `./data`): SQLite database, audit logs, evidence files. Credentials
  are encrypted with a master key kept in the OS keyring (or a key file in containers).

## Run it locally

```powershell
python -m venv .venv
.venv\Scripts\pip install -e .[dev]
.venv\Scripts\switchboard init
.venv\Scripts\switchboard serve
```

Open http://127.0.0.1:8766 and log in. Then:

1. Create a case. Choose the approval mode: **manual** (you approve each query), **batch** (you approve groups of
   queries the agent submits together) or **auto** (queries run straight away, within the limits).
2. Add a connection, for example Elastic with config `{"url": "https://kibana.example:5601", "mode": "kibana"}`
   and sign-in method `api_key`. Enter the credential on the connection page. Switchboard checks it and shows
   whether it could change data on the platform. Writes are blocked either way.
3. Create an agent key on the case's **Agent keys** page. It is shown once, with an `.mcp.json` snippet
   (also in [examples/mcp.json](examples/mcp.json)).
4. In the agent's project, set `SWITCHBOARD_AGENT_KEY` and add the snippet to `.mcp.json`. Give the agent
   [AGENT.md](AGENT.md) as its instructions.

Without MCP, the agent can use the web API with `curl`: see the end of [AGENT.md](AGENT.md).

## Run it in a container

```powershell
docker compose build
docker compose run --rm switchboard init --key-file /run/secrets/master_key
docker compose up -d
```

The master key is written to `./secrets/master.key`. Back it up: without it, stored credentials can't be read.
Compose publishes the ports on 127.0.0.1 only, which is why it may serve plain HTTP inside the container.

## Central hosting

Set `SWITCHBOARD_BIND=0.0.0.0`, `SWITCHBOARD_TLS_CERT`, `SWITCHBOARD_TLS_KEY`, and
`SWITCHBOARD_ALLOWED_HOSTS=switchboard.example.internal` (requests with any other Host header are refused).
v1 has a single admin account; named analyst accounts and SSO for Switchboard itself are on the roadmap.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `SWITCHBOARD_HOME` | `data` | data folder |
| `SWITCHBOARD_BIND` | `127.0.0.1` | listen address for both ports |
| `SWITCHBOARD_MCP_PORT` / `SWITCHBOARD_ADMIN_PORT` | `8765` / `8766` | ports |
| `SWITCHBOARD_TLS_CERT` / `SWITCHBOARD_TLS_KEY` | none | TLS; required off loopback |
| `SWITCHBOARD_ALLOWED_HOSTS` | loopback only | extra Host header values to accept |
| `SWITCHBOARD_MASTER_KEY` / `SWITCHBOARD_MASTER_KEY_FILE` | OS keyring | master key source |
| `SWITCHBOARD_ALLOW_PLAINTEXT_IN_CONTAINER` | off | allow plain HTTP off loopback (containers with ports bound to 127.0.0.1) |

Time policy defaults (change them in Settings, per case, or per connection): 24 h default range when the agent
sets none, 30 days maximum, 2 concurrent queries and 30 queries a minute per connection. Rows and result size
are not capped.

## Commands

- `switchboard init [--key-file PATH]`: data folder, master key, admin password.
- `switchboard serve [--check-only]`: run both listeners.
- `switchboard set-admin-password`
- `switchboard verify [--case ID]`: check the audit hash chains (exit code 2 if tampered).
- `switchboard create-agent-key --case ID --label NAME`

## Tests

```powershell
.venv\Scripts\python.exe -m pytest -q
```

## Legacy harnesses

`legacy/SentinelHarness` and `legacy/ElasticHarness` are the earlier single-platform harnesses that
Switchboard's connectors were ported from. Their case data folders stay out of git. Their virtual environments
were made in the old location and need recreating if you want to run them.

## Status

Smoke test, 2026-12-31, Windows, local (no real platform available):

- `switchboard init` with a key file and `switchboard serve`: both listeners up on 127.0.0.1.
- Admin UI: logged in, created a case (manual approval), added an Elastic connection pointing at a host that
  doesn't exist, saved an API key. The credential check failure is shown plainly on the connection page.
- Agent key created in the UI and used over **MCP** (`status`, 12 tools listed) and over the **web API**
  (`status`, `query`). A query waited for approval, was approved in the UI, ran, and failed with the network
  error, all recorded in the audit trail. An ES|QL write attempt was refused by the read-only guard.
- Dashboard charts, refusals and errors render; live activity updates.
- Found and fixed during the run: empty platform list on the "Add connection" form, a dead "Activity" link,
  hidden credential-check errors, clipped chart labels.
- Not tested: the Docker image (not built here), TLS serving, the Sentinel device-code sign-in against
  Microsoft, and any real Elastic or Sentinel tenant.
