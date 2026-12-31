# Elastic Harness

A read-only, fully audited way for Claude Code to query Elasticsearch (directly or through Kibana)
during an investigation. You hold the credentials and approve the hypotheses. Claude runs queries
and proposes findings, and every finding has to cite stored log evidence.

```
 Claude Code ──MCP (stdio)──► elastic_harness.server ──► read-only guard ──► Elastic / Kibana
                                    │                                    (Chromium UA, your session)
 You ──── eh (CLI) ─────────────────┤
                                    ▼
             harness_data/cases/<case>/audit.jsonl   (HMAC-chained, append-only)
             harness_data/cases/<case>/evidence/Q-*.json   (full responses, SHA-256 in the audit log)
```

## Controls

| Requirement | How it is enforced |
|---|---|
| Read/query only | An allowlist guard (`guard.py`) sits in the HTTP transport, so every request passes through it. Only `_search`, `_count`, ES\|QL `_query`, `_field_caps`, `_cat/indices`, `_resolve/index`, `GET _doc`, `_security/_authenticate` and `_has_privileges` are allowed, with allowlisted parameters and body keys. Anything else (PUT/DELETE, `_bulk`, `*_by_query`, `_reindex`, snapshots, security changes…) is refused before it is sent, and the refusal is logged. At login the harness also checks whether the credential *could* write, and refuses it unless you pass `--allow-write-capable` (that acceptance is logged too). |
| Every query and action is logged | Every MCP tool call and CLI command writes to `audit.jsonl`: the query body, purpose, linked hypothesis, status, a result summary and the SHA-256 of the evidence file. Denied and failed requests are logged as well. Each record is HMAC-SHA256 chained, with the key kept in Windows Credential Manager, so editing, deleting or reordering records is detected (`eh verify`). |
| You approve hypotheses | Claude can only *propose* them. Approving, rejecting or closing a hypothesis and confirming or rejecting a finding all go through the CLI. These commands need an interactive terminal **and** the case approver passphrase you set at `init-case`. The MCP server has no code path for any of them. |
| Findings are backed by log evidence | `record_finding` only works against an **approved** hypothesis and must cite a query ID plus a document (with fields), aggregation buckets, a count or ES\|QL rows. The harness reopens the stored evidence, checks its hash, rejects citations that don't exist (wrong doc, missing field, absent bucket, row out of range) and copies the cited values **verbatim** into the finding. Reports print those values under each claim. |
| Browser user-agent, never Claude | Requests send a standard Chrome-on-Windows `User-Agent` and `sec-ch-ua` headers. A custom UA is rejected if it isn't Chromium or contains `claude`, `anthropic`, `python`, `httpx`, `curl`, `bot` and similar. No Elastic client-library headers are sent (the official ES client isn't used). |
| No direct delegation | Claude never gets the credentials and never builds raw URLs. It calls typed MCP tools, and the harness makes the request with *your* session from the vault. `.claude/settings.json` blocks Claude from curl/Invoke-WebRequest/WebFetch, from reading the credential vault, from the approval/login commands, from the terminal-injection tool, and from editing `harness_data/`, the harness code and its own config. |

## Setup (once)

```powershell
cd "path\to\ElasticHarness"
```
```powershell
.\.venv\Scripts\python.exe -m pip install -e .
```

Run all `eh` commands **yourself, in your own terminal**, not through Claude:

```powershell
.\.venv\Scripts\eh.exe init-case padacre --description "PetraGroup ransomware"
```
```powershell
.\.venv\Scripts\eh.exe configure --profile prod --url https://logsearch.example.com:9200 --mode elasticsearch
```
For Kibana (when the ES port isn't reachable), use the Kibana base URL with `--mode kibana`. Queries then go through Kibana's Console proxy. Add `--ca-cert C:\path\ca.pem` for a private CA.

### Log in (pick one)

```powershell
.\.venv\Scripts\eh.exe login --method apikey
```
```powershell
.\.venv\Scripts\eh.exe login --method password --username jdoe
```
```powershell
.\.venv\Scripts\eh.exe login --method cookie
```

- **apikey** (recommended): paste the encoded key, or the id and secret.
- **password**: in Elasticsearch mode this exchanges the password for an OAuth2 access/refresh token, so the password isn't stored. If the token service isn't available to your user, re-run with `--store-password` to use Basic auth, with the password kept in Credential Manager. In Kibana mode it performs the Kibana basic login and stores only the `sid` session cookie.
- **cookie** (Kibana mode): paste the `sid` cookie from a browser session you're already logged into. Use this for SSO/SAML-only Kibana.

Secrets go to Windows Credential Manager only. They never go into `harness_data/` or the audit log, and Claude never sees them.

### Recommended read-only API key
Ask an Elastic admin to create one (Kibana Dev Tools):
```
POST /_security/api_key
{
  "name": "ir-harness-readonly",
  "expiration": "14d",
  "role_descriptors": {
    "ir_read": {
      "cluster": [],
      "indices": [{ "names": ["logs-*", "winlogbeat-*", "filebeat-*"],
                    "privileges": ["read", "view_index_metadata", "monitor"] }]
    }
  }
}
```
Then use the `encoded` value with `eh login --method apikey`.

### Start Claude Code in this folder
Claude Code picks up `.mcp.json` and `.claude/settings.json`. Approve the `elastic-harness` server when asked. Ask Claude to run `connection_status` first.

## Investigating

1. Claude explores and queries. Each result comes back with a `query_id`.
2. Claude proposes hypotheses. You review them:
   ```powershell
   .\.venv\Scripts\eh.exe review
   ```
   (or `eh approve H-000012 --note "..."` / `eh reject ...`)
3. Claude records findings against approved hypotheses. `eh review` shows each finding with its verbatim evidence, and you confirm or reject it.
4. Close hypotheses when you're done: `eh close H-000012 --outcome supported|refuted|inconclusive --note "..."`.
5. Check integrity and produce the report:
   ```powershell
   .\.venv\Scripts\eh.exe verify
   ```
   ```powershell
   .\.venv\Scripts\eh.exe report
   ```

Other commands: `eh status`, `eh hypotheses`, `eh findings`, `eh queries --tail 50`, `eh log --tail 40`, `eh logout`, `eh cases`, `eh use-case <name>`.

## MCP tools (what Claude can do)

`connection_status`, `list_indices`, `list_fields`, `search` (Query DSL with time-range, aggs, sort/search_after), `count`, `esql`, `get_document`, `get_query_result` (page through stored evidence), `list_queries`, `propose_hypothesis`, `list_hypotheses`, `record_finding`, `list_findings`.

## Limits

- The controls stop Claude from using the harness to write, approve or fake evidence. They are not a sandbox against a hostile local user. Anyone with your Windows session can read Credential Manager and recompute the HMAC chain. Keep a copy of the `eh verify` head hash with your case notes (for example in the report) to anchor the log.
- `harness_data/` is under OneDrive by default. Set `EH_HOME` to put case data somewhere else (for example a local evidence volume). Point the `.mcp.json` `env` at the same path.
- Findings prove that the cited values exist in the logs. Whether those values support the statement is for you to judge in `eh review`.
- The `Write(...)` entries in `.claude/settings.json` don't do anything. Claude Code applies the `Edit(...)` rules to all file-writing tools, so you can delete the `Write(...)` lines.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```
The tests run against a mock Elastic and cover the guard allow/deny lists, browser headers, the end-to-end hypothesis/finding workflow, rejection of citations that aren't in the evidence, Kibana proxy and cookie modes, and detection of audit and evidence tampering.
