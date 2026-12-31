# Switchboard Plan 1 — Core, Sentinel, Elastic

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A runnable Switchboard server (agent MCP listener + admin web UI) with the full query pipeline,
approvals, audit, evidence, groups, findings, dashboards, and working Sentinel and Elastic connectors.

**Architecture:** One Python process runs two uvicorn servers: Starlette admin app (`:8766`) and FastMCP
streamable-HTTP app (`:8765`). Both share one SQLite DB, an AES-GCM secret store, per-case HMAC audit chains
and a content-addressed evidence store. Every platform call goes through `Gateway`, which checks the
connector's allow-list before attaching credentials. Connectors are plain classes behind one protocol.

**Tech Stack:** Python ≥ 3.11, `mcp` (FastMCP, Starlette, uvicorn come with it), `httpx`, `cryptography`,
`jinja2`, `msal`, `keyring`; tests with `pytest` and `httpx.MockTransport`. stdlib `sqlite3`.

**Spec:** `docs/superpowers/specs/2026-12-31-switchboard-design.md`

Later plans: Plan 2 = Splunk, CrowdStrike, SentinelOne + login helper. Plan 3 = Google SecOps, Velociraptor.

## Global Constraints

- Python ≥ 3.11. Package `switchboard` under `src/`. Tests under `tests/`. Run with `.venv\Scripts\python.exe -m pytest -q`.
- Both listeners bind `127.0.0.1` by default (`SWITCHBOARD_BIND`). Agent MCP port `8765`, admin port `8766`.
  Binding anything other than loopback requires `SWITCHBOARD_TLS_CERT` + `SWITCHBOARD_TLS_KEY` or the server refuses to start.
- An agent key is never accepted by the admin listener; the admin session cookie is never accepted by the MCP listener.
- Secrets are write-only: no API, page, log line, audit record, evidence file or tool result ever contains a secret value.
- Every platform request is audited **before** it is sent. Refusals are audited with the failing check.
- Read-only: a request not on the connector's allow-list is refused before credentials are attached, even if the credential could write.
- Only `search` calls need a time bound. Defaults: default range **24h**, max range **30d**, concurrency **2** per connection, rate **30 queries/min** per connection. The agent sets `time_from`/`time_to`; defaults apply only when it doesn't.
- **No** cap on rows or bytes returned to the agent. **No** case budget.
- Approval modes per case (override per connection): `manual`, `batch`, `auto`. Approve/reject only from the admin listener.
- Caller identity per connection; default UA is exactly `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36` plus the `sec-ch-ua*` headers from `ElasticHarness/elastic_harness/config.py:chromium_headers`. Extra headers may never be `Authorization`, `Cookie`, `Host`.
- One agent key ⇒ one case. Every agent-visible read is filtered by that case; ids from another case return "not found".
- IDs: queries `Q-000001`, batches `B-000001`, groups `G-0001`, findings `F-0001`, notes `N-0001` (per case sequence).
- Token estimate = `ceil(len(tool_response_json) / 4)`, always labelled estimate.
- Results returned to the agent are wrapped: `{"untrusted_data": true, ...}` with `query_id`, `evidence_sha256`, `row_count`, `est_tokens`.
- No new dependency beyond the Tech Stack line. No front-end build step; charts are server-rendered SVG.

## Review Focus

1. **Credential expires mid-case** (401 from platform) → connection status becomes `needs_reauth`, the query is `failed` with "sign in again in the Switchboard UI", the UI shows it. Test in Task 7.
2. **Server restarts with queries in flight** → `pending_approval` stays pending; `queued`/`running` become `failed` with error `interrupted by restart`. Test in Task 7.
3. **Bad time input from the agent** (`time_from` after `time_to`, non-ISO text, no timezone, range > 30d) → refused with a message naming the problem; timezone-less values are refused, not guessed. Test in Task 5.
4. **Very large result** (10 000 rows) → stored, hash-verifies, fully returned, `get_query` pages it. Test in Task 7.
5. **Cross-case access** with a valid agent key (query id, group id, connection name from another case) → "not found", nothing leaked, refusal audited. Test in Task 10.

---

### Task 1: Repository and skeleton

**Files:**
- Create: `pyproject.toml`, `.gitignore`, `src/switchboard/__init__.py`, `src/switchboard/util.py`, `src/switchboard/settings.py`, `tests/conftest.py`, `tests/test_settings.py`

**Interfaces:**
- Produces:
  - `util.SwitchboardError(Exception)` — message safe to show the agent. Subclasses: `NotFound`, `Refused(check: str, reason: str)`, `AuthRequired`.
  - `util.canonical_json(obj) -> bytes` (sorted keys, compact, `ensure_ascii=False`, `default=str`), `util.sha256_hex(data: bytes) -> str`, `util.utcnow() -> str` (ISO, ms, `Z`), `util.now() -> datetime` (aware UTC; tests monkeypatch it).
  - `settings.Settings` dataclass: `home: Path`, `bind: str`, `mcp_port: int`, `admin_port: int`, `tls_cert: str|None`, `tls_key: str|None`; `Settings.from_env() -> Settings` reading `SWITCHBOARD_HOME` (default `./data`), `SWITCHBOARD_BIND`, `SWITCHBOARD_MCP_PORT`, `SWITCHBOARD_ADMIN_PORT`, `SWITCHBOARD_TLS_CERT`, `SWITCHBOARD_TLS_KEY`; `Settings.check() -> None` raises `SwitchboardError` if bind is not loopback and TLS is unset.
  - `tests/conftest.py` fixture `home(tmp_path)` returning a `Settings` with `home=tmp_path`.

- [ ] **Step 1:** `git init` in `C:\Users\mikev\Documents\Code\Switchboard`; `.gitignore` covers `.venv/`, `data/`, `**/harness_data/`, `**/investigations/`, `**/.harness/`, `config.toml`, `__pycache__/`, `.pytest_cache/`, `*.egg-info/`.
- [ ] **Step 2:** `pyproject.toml`: name `switchboard`, deps `mcp>=1.2`, `httpx>=0.27`, `cryptography>=42`, `jinja2>=3.1`, `msal>=1.28`, `keyring>=24`; extra `dev = ["pytest>=8"]`; script `switchboard = "switchboard.cli:main"`; pytest `pythonpath = ["src"]`. Create venv and `pip install -e ".[dev]"`.
- [ ] **Step 3: Write failing tests** `test_non_loopback_without_tls_refused` (`Settings(bind="0.0.0.0", tls_cert=None…).check()` raises), `test_loopback_ok` (`127.0.0.1` and `::1` pass), `test_defaults` (ports 8765/8766, bind `127.0.0.1`).
- [ ] **Step 4:** Run `pytest tests/test_settings.py -v` → FAIL (module missing). Implement. Run → PASS.
- [ ] **Step 5:** Commit `chore: switchboard skeleton` (do not add the two legacy harness folders yet; they are moved in Task 13).

### Task 2: Secret store and master key

**Files:**
- Create: `src/switchboard/secretstore.py`, `tests/test_secretstore.py`

**Interfaces:**
- Consumes: `Settings`, `db.connect` (Task 3 creates the `secret` table; for this task the store creates its own table `secret(ref TEXT PRIMARY KEY, nonce BLOB, blob BLOB, updated_at TEXT)` with `CREATE TABLE IF NOT EXISTS`).
- Produces:
  - `load_master_key(settings: Settings) -> bytes` — order: env `SWITCHBOARD_MASTER_KEY` (urlsafe base64 of 32 bytes), file at `SWITCHBOARD_MASTER_KEY_FILE`, `keyring.get_password("Switchboard", "master_key")`. `init_master_key(settings) -> str` generates 32 random bytes and stores them in keyring; returns where it was stored. Raises `SwitchboardError("no master key …")` if none found.
  - `SecretStore(conn: sqlite3.Connection, key: bytes)`: `put(ref: str, value: dict) -> None`, `get(ref: str) -> dict | None`, `delete(ref: str) -> None`, `exists(ref) -> bool`. AES-GCM, fresh 12-byte nonce per write, `ref` used as associated data.

- [ ] **Step 1: Write failing tests:** `test_roundtrip`, `test_wrong_key_fails` (`get` raises `SwitchboardError`, not returning garbage), `test_ref_is_bound` (copying ciphertext row to another ref fails to decrypt), `test_blob_not_plaintext` (raw DB bytes do not contain the secret string), `test_master_key_env` (env var wins), `test_no_master_key` (raises with message containing `SWITCHBOARD_MASTER_KEY`).
- [ ] **Step 2:** Run → FAIL. Implement with `cryptography.hazmat.primitives.ciphers.aead.AESGCM`. Run → PASS.
- [ ] **Step 3:** Commit `feat: encrypted secret store`.

### Task 3: Database, audit chain, evidence store

**Files:**
- Create: `src/switchboard/db.py`, `src/switchboard/audit.py`, `src/switchboard/evidence.py`, `tests/test_audit.py`, `tests/test_evidence.py`

**Interfaces:**
- Produces:
  - `db.connect(path: Path) -> sqlite3.Connection` — WAL, `row_factory=sqlite3.Row`, `check_same_thread=False`, runs `SCHEMA` (all tables below, `CREATE TABLE IF NOT EXISTS`). `db.Database(path)` holds the connection plus a `threading.RLock`; `db.tx()` context manager = lock + transaction. Every module uses `Database.tx()`.
  - Tables: `admin(id INTEGER PRIMARY KEY CHECK(id=1), password_hash, salt, created_at)`, `setting(key PRIMARY KEY, value_json)`, `case_(id PRIMARY KEY, title, approval_mode, policy_json, status, created_at, closed_at)`, `connection(id INTEGER PK, case_id, name, platform, config_json, auth_method, caller_json, policy_json, approval_mode NULL, probe_json, status, status_detail, created_at, UNIQUE(case_id,name))`, `credential(connection_id PK, method, secret_ref, expires_at, obtained_by, obtained_at)`, `agent_key(id INTEGER PK, key_hash UNIQUE, label, case_id, created_at, expires_at, revoked_at, last_used_at)`, `grp(id, case_id, kind, name, description, parent_id, status, created_at, PRIMARY KEY(case_id,id))`, `query(id, case_id, connection_id, agent_key_id, tool, language, query_text, options_json, purpose, time_from, time_to, group_id, batch_id, approval_state, approved_by, status, refusal_check, error, http_calls, row_count, bytes, est_tokens, duration_ms, evidence_sha256, platform_stats_json, created_at, started_at, finished_at, PRIMARY KEY(case_id,id))`, `batch(id, case_id, purpose, group_id, state, decided_by, created_at, PRIMARY KEY(case_id,id))`, `finding(id, case_id, group_id, statement, citations_json, status, reviewed_by, note, created_at, PRIMARY KEY(case_id,id))`, `note(id, case_id, group_id, text, created_at, PRIMARY KEY(case_id,id))`, `secret(...)` as in Task 2, `seq(case_id, prefix, n, PRIMARY KEY(case_id,prefix))`.
  - `db.next_id(conn, case_id: str, prefix: str, width: int) -> str` (e.g. `Q`, 6 → `Q-000001`).
  - `audit.AuditLog(path: Path, key: bytes)` — port of `ElasticHarness/elastic_harness/audit.py` (HMAC-SHA256 chain, `seq`, `prev_hash`, `GENESIS`), with `threading.Lock` instead of the file lock. Methods `append(action: str, actor: str, details: dict) -> dict`, `read_all(verify=True) -> list[dict]`, `head() -> dict|None`, `verify() -> dict` (`{"ok", "records", "head_hash", "problems": []}`). `AuditTamperError(SwitchboardError)`.
  - `audit.Auditor(settings, secrets: SecretStore)` — `for_case(case_id) -> AuditLog` at `home/audit/<case_id>.jsonl`, `server() -> AuditLog` at `home/audit/_server.jsonl`; key per chain at secret ref `audit:<case_id>` / `audit:_server`, created on first use. Actor strings: `admin`, `agent:<key label>`, `system`.
  - `evidence.EvidenceStore(root: Path)` — `save(case_id: str, doc: dict) -> str` writes canonical JSON to `root/<case_id>/<sha>.json` read-only and returns sha256 of the canonical bytes (idempotent if same content exists); `load(case_id, sha) -> dict` re-hashes and raises `EvidenceError` on mismatch. Evidence doc shape: `{"query_id", "connection", "request": {...}, "columns": [...], "rows": [...], "raw": <platform response or list of pages>}`.

- [ ] **Step 1: Write failing tests** (port the tamper tests from `ElasticHarness/tests/test_harness.py`): `test_chain_verifies`, `test_edit_detected`, `test_delete_detected`, `test_reorder_detected`, `test_wrong_key_detected`, `test_evidence_roundtrip`, `test_evidence_tamper_detected` (chmod writable, edit a row, `load` raises), `test_next_id_per_case` (`Q-000001` then `Q-000002`; other case starts at `Q-000001`).
- [ ] **Step 2:** Run → FAIL. Implement. Run → PASS.
- [ ] **Step 3:** Commit `feat: db schema, audit chain, evidence store`.

### Task 4: Cases, connections, agent keys, groups, findings

**Files:**
- Create: `src/switchboard/cases.py`, `src/switchboard/citations.py`, `tests/test_cases.py`, `tests/test_citations.py`

**Interfaces:**
- Consumes: `Database`, `SecretStore`, `Auditor`, `EvidenceStore`.
- Produces (`cases.Repo(db, secrets, auditor, evidence)`; every mutating method takes `actor: str` and writes one audit record to the case chain, config changes also to the server chain):
  - `create_case(case_id: str, title: str, approval_mode: str, actor) -> dict` (id regex `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`; mode in `manual|batch|auto`), `get_case(case_id) -> dict`, `list_cases() -> list[dict]`, `update_case(case_id, actor, **fields)`, `close_case(case_id, actor)`.
  - `create_connection(case_id, name, platform, config: dict, auth_method: str, actor, caller: dict|None=None, policy: dict|None=None, approval_mode: str|None=None) -> dict` (validates via `connectors.get(platform).validate_config(config)` and `auth_method in connector.auth_methods`), `get_connection(case_id, name) -> dict` (raises `NotFound`), `list_connections(case_id) -> list[dict]`, `update_connection(...)`, `set_connection_status(conn_id, status: str, detail: str)`, `set_probe(conn_id, probe: dict)`.
  - `put_credential(conn_id, method, secret: dict, actor, expires_at=None)` (secret into `SecretStore` ref `cred:<conn_id>`; audit records only field **names**), `get_credential(conn_id) -> dict|None` (internal use by gateway only; never exposed), `delete_credential(conn_id, actor)`.
  - `create_agent_key(case_id, label, actor, expires_at=None) -> str` returns plaintext `sbk_` + 32 urlsafe bytes once; stores sha256. `resolve_agent_key(plaintext) -> dict|None` (rejects revoked/expired; updates `last_used_at`). `revoke_agent_key(key_id, actor)`. `list_agent_keys(case_id)`.
  - Groups: `create_group(case_id, kind, name, description, parent_id, actor) -> dict` (`kind` free text, lower-cased, max 32; `parent_id` must exist in same case and must not create a cycle), `list_groups(case_id) -> list[dict]` (flat, with `parent_id`), `update_group(case_id, group_id, actor, name=None, description=None, parent_id=None, status=None)` (status only for kind `hypothesis`: `open|supported|refuted|inconclusive`), `merge_groups(case_id, src_id, dst_id, actor)` (moves queries/batches/findings/notes/children to dst, deletes src), `move_query(case_id, query_id, group_id|None, actor)`.
  - Notes/findings: `add_note(case_id, text, group_id, actor) -> str`, `record_finding(case_id, group_id, statement, citations: list[dict], actor) -> str`, `review_finding(case_id, finding_id, decision: "confirmed"|"rejected", note, actor)`.
  - `citations.verify(repo, case_id, citations: list[dict]) -> list[dict]` — generic port of `SentinelHarness/src/sentinel_harness/case.py:verify_citations` + `values_match`/`_norm`: each citation `{query_id, row: int, fields: {col: value}}`; query must belong to the case and be `succeeded`; loads evidence by `evidence_sha256`; row in range; ≥1 field; values match. Returns enriched citations (`rows_sha256` replaced by `evidence_sha256`, plus `connection`, `query_text`). Raises `Refused("citation", "...all errors joined...")`.

- [ ] **Step 1: Write failing tests:** `test_agent_key_shown_once_hash_stored` (DB has no plaintext), `test_revoked_key_rejected`, `test_credential_never_in_audit` (put a secret `{"api_key":"S3CRET"}`; no audit line or DB column other than `secret.blob` contains `S3CRET`), `test_group_tree_and_cycle_refused`, `test_merge_groups_moves_children`, `test_hypothesis_status_only_on_hypothesis_kind`, `test_connection_unique_per_case`, citation tests ported from Sentinel: `test_citation_matches`, `test_citation_value_mismatch_refused`, `test_citation_other_case_refused`, `test_citation_failed_query_refused`, `test_citation_row_out_of_range`.
- [ ] **Step 2:** Run → FAIL. Implement (connector validation can use a stub registry in tests via monkeypatch). Run → PASS.
- [ ] **Step 3:** Commit `feat: cases, connections, keys, groups, findings`.

### Task 5: Policy and time ranges

**Files:**
- Create: `src/switchboard/policy.py`, `tests/test_policy.py`

**Interfaces:**
- Produces:
  - `Policy` dataclass: `default_range_hours: int = 24`, `max_range_days: int = 30`, `concurrency: int = 2`, `rate_per_min: int = 30`. `Policy.merge(*overrides: dict|None) -> Policy` (later wins; unknown keys raise).
  - `TimeRange(start: datetime, end: datetime)` with `.iso() -> tuple[str, str]`.
  - `resolve_time_range(time_from: str|None, time_to: str|None, policy: Policy, now: datetime) -> TimeRange` — both absent: `[now - default, now]`; only `time_from`: end = now; only `time_to`: start = to − default. Accepts ISO 8601 with offset or `Z`, and relative `-24h`, `-7d`, `-30m` for `time_from`. Refuses (`Refused("time_range", …)`): unparsable, no timezone, start ≥ end, range > max, end more than 5 minutes in the future.

- [ ] **Step 1: Write failing tests:** `test_default_range_24h`, `test_agent_range_used`, `test_relative_from`, `test_naive_timestamp_refused`, `test_reversed_refused`, `test_over_max_refused` (31d), `test_exactly_max_ok` (30d), `test_merge_override_order`, `test_merge_unknown_key_raises`.
- [ ] **Step 2:** Run → FAIL. Implement. Run → PASS.
- [ ] **Step 3:** Commit `feat: policy and time ranges`.

### Task 6: Connector protocol and gateway

**Files:**
- Create: `src/switchboard/connectors/__init__.py`, `src/switchboard/connectors/base.py`, `src/switchboard/gateway.py`, `src/switchboard/caller.py`, `tests/test_gateway.py`

**Interfaces:**
- Produces:
  - `caller.DEFAULT_UA` (exact string in Global Constraints), `caller.headers(caller_cfg: dict|None) -> dict[str,str]` (UA + `sec-ch-ua*` derived from the UA like `chromium_headers`, plus allowed extra headers; raises on `Authorization|Cookie|Host` in extras). Any UA string is allowed (user decides); empty is refused.
  - `base.Route(method: str, host: str, path: str, name: str)` — `host`/`path` are regexes, compiled full-match, case-insensitive path.
  - `base.Result(columns: list[str], rows: list[dict], raw: Any, stats: dict = {})`.
  - `base.AuthMaterial(headers: dict, cookies: dict, cert: tuple|None = None)`.
  - `base.Connector` (ABC). Class attributes: `platform: str`, `auth_methods: tuple[str,...]`, `routes: tuple[Route,...]`, `tools: dict[str, str]` (extra lookup tools → description). Methods:
    - `validate_config(config: dict) -> dict`
    - `base_hosts(config) -> set[str]` (hosts this connection may contact)
    - `check_query(query: str, options: dict) -> None` (raise `Refused("guard", …)`)
    - `call_kind(tool: str, options: dict) -> "search"|"lookup"`
    - `is_costly(ctx, query, options) -> bool` (default False)
    - `run_query(ctx: "RunContext", query: str, tr: TimeRange|None, options: dict) -> Result`
    - `describe(ctx, what: str, options: dict) -> Result`
    - `lookup(ctx, tool: str, args: dict) -> Result`
    - `auth(ctx_cred: dict, connection: dict, resource: str|None) -> AuthMaterial`
    - `sign_in(connection: dict, method: str, inputs: dict, http: httpx.Client) -> dict` (admin side; returns secret dict to store; may return `{"pending": {...}}` for device code)
    - `complete_sign_in(connection, pending: dict, http) -> dict` (device-code polling)
    - `probe(ctx) -> dict` (`{"write_capable": bool|None, "identity": str|None, "detail": ...}`)
    - `check_http(method: str, url: str, params: dict|None, body) -> str` default: match `routes` against host+path, return route name, else raise `Refused("allowlist", …)`.
  - `connectors.REGISTRY: dict[str, Connector]`, `connectors.get(platform) -> Connector`.
  - `gateway.Gateway(repo, auditor, transport: httpx.BaseTransport|None = None)` and `RunContext` (created by the engine per query) with `ctx.http(method, url, *, params=None, json=None, data=None, headers=None, resource=None) -> httpx.Response`, `ctx.sleep(seconds)`, `ctx.deadline: float`, `ctx.connection: dict`, `ctx.query_id`. `ctx.http` order: `connector.check_http` → host in `base_hosts` → credential → `connector.auth` → `caller.headers` → send (timeout from config, default 180s) → audit `http.request` (route, method, URL without query secrets, status, ms, platform request id header if any, UA). Refusals audited as `http.refused`. 401/403 on a credentialed call → raise `AuthRequired` and set connection status `needs_reauth`.

- [ ] **Step 1: Write failing tests** with a dummy connector (routes `GET api.test /v1/items`): `test_unlisted_route_refused_before_auth` (credential provider spy never called; audit has `http.refused`), `test_other_host_refused`, `test_listed_route_sent_with_auth_and_ua` (MockTransport sees `Authorization`, default UA, `sec-ch-ua`), `test_custom_ua_used`, `test_forbidden_extra_header_refused`, `test_401_sets_needs_reauth`, `test_http_audited_with_status`.
- [ ] **Step 2:** Run → FAIL. Implement. Run → PASS.
- [ ] **Step 3:** Commit `feat: connector protocol and read-only gateway`.

### Task 7: Query engine and approvals

**Files:**
- Create: `src/switchboard/engine.py`, `src/switchboard/metrics.py`, `tests/test_engine.py`

**Interfaces:**
- Consumes: Repo, Gateway, Policy, connectors, EvidenceStore.
- Produces `engine.Engine(repo, gateway, evidence, policy_defaults: Policy, wait_seconds: float = 20.0)`:
  - `submit(agent: dict, connection: str, query: str, purpose: str, time_from=None, time_to=None, options=None, group_id=None, tool="query", batch_id=None) -> dict` — checks in this order, each failure stored as `status=refused` with `refusal_check` and audited: (1) purpose non-empty, connection in agent's case and status `ok`, group in case; (2) `connector.check_query`; (3) if `call_kind == "search"`: `resolve_time_range`; (4) approval: mode = connection override or case mode; `auto` and not costly → `queued`; else `pending_approval` (`batch` mode with no `batch_id` creates a batch of one); (5) concurrency/rate (per-connection semaphore + 60-s sliding window; waits, never refuses). Audit `query.requested` before step 5 dispatch. Execution on a `ThreadPoolExecutor`; result normalised by connector, saved as evidence, row/bytes/duration recorded, `query.completed`/`query.failed` audited. The call waits up to `wait_seconds` and returns `query_view(...)`, or `{"status": "running"|"pending_approval", "query_id"}`.
  - `submit_batch(agent, purpose, queries: list[dict], group_id=None) -> dict` — creates batch; each item goes through checks 1–3 now; refused items reported; approval per mode (`auto` runs all immediately).
  - `approve(case_id, query_ids: list[str], actor)`, `reject(case_id, query_ids, actor, note)`, `decide_batch(case_id, batch_id, approve: bool, actor, note="")`.
  - `get(agent_or_case, query_id, offset=0, limit=None) -> dict` — status; when succeeded, rows `[offset:offset+limit]` (limit None = all).
  - `query_view(case_id, query_id, offset=0, limit=None) -> dict` — wrapped result per Global Constraints.
  - `recover_on_start()` — `queued`/`running` → `failed` "interrupted by restart" (audited).
  - `metrics.estimate_tokens(obj) -> int`; the engine stores `est_tokens` of every tool response it returns (accumulated per query).

- [ ] **Step 1: Write failing tests** (dummy connector, MockTransport): `test_auto_runs_and_stores_evidence`, `test_manual_waits_then_approve_runs`, `test_reject_never_sends` (MockTransport call count 0), `test_batch_approve_all`, `test_batch_mode_single_query_is_batch_of_one`, `test_costly_needs_approval_in_auto`, `test_guard_refusal_recorded_and_not_sent`, `test_search_without_time_gets_default`, `test_lookup_has_no_time_bound`, `test_audit_requested_before_http` (index of `query.requested` < first `http.request`), `test_concurrency_limit` (3 slow queries, max 2 in flight), `test_needs_reauth_fails_query` (Review Focus 1), `test_restart_recovery` (Review Focus 2), `test_large_result_10000_rows` (Review Focus 4: full rows returned, evidence verifies, `get(offset=9990, limit=20)` returns 10), `test_est_tokens_recorded`.
- [ ] **Step 2:** Run → FAIL. Implement. Run → PASS.
- [ ] **Step 3:** Commit `feat: query engine with approval modes`.

### Task 8: Elastic connector

**Files:**
- Create: `src/switchboard/connectors/elastic.py`, `src/switchboard/connectors/elastic_guard.py`, `tests/test_elastic.py`
- Source to port: `ElasticHarness/elastic_harness/guard.py` (whole file → `elastic_guard.py`), `client.py` (auth headers, Kibana proxy, login flows, `parse_privileges`, `PRIV_CHECK_*`), `config.py:chromium_headers` (already in `caller.py`), tests in `ElasticHarness/tests/test_harness.py`.

**Interfaces:**
- Produces `ElasticConnector(Connector)`: `platform="elastic"`, `auth_methods=("api_key","basic","session_cookie")` (`browser_login` added in Plan 2). Config: `url`, `mode` (`elasticsearch`|`kibana`), `verify_tls`, `ca_cert`, `time_field` (default `@timestamp`), `kibana_provider_type/name`, `timeout_seconds`.
  - `check_http` override: in `kibana` mode only `POST {url}/api/console/proxy` (and the auth-only login paths, only from `sign_in`), and the **inner** `path`/`method` query params are checked with `elastic_guard.check_request`; in `elasticsearch` mode `check_request` on the path directly.
  - Query languages via `options.language`: `dsl` (default; `options.index` required; body keys per `SEARCH_BODY_KEYS`), `esql`, `count`. Time bound: DSL → wrap `query` in `bool.filter` with `range[time_field]{gte,lte}`; ES|QL → body `filter` range; count → same as DSL.
  - Normalise: hits → rows `{"_index","_id", **flattened _source}`; aggregations → rows `{"agg": path, "key", "doc_count", ...sub-values}`; count → `[{"count": n}]`; ES|QL → zip columns/values.
  - `describe(what)`: `indices` (`_cat/indices?format=json`), `fields` (`_field_caps`, `options.index`).
  - `lookup("get_document", {index, id})`.
  - `sign_in`: `api_key` (encoded, or id+secret), `basic` (ES: OAuth2 password grant → bearer with refresh; fallback store basic only if `inputs.store_password`; Kibana: `/internal/security/login` → `sid` cookie), `session_cookie` (Kibana; `cookie_name` default `sid`). Bearer refresh on 401 stays inside `auth`/gateway retry via `connector.refresh(cred) -> dict|None`.
  - `probe`: `_security/_authenticate` + `_has_privileges` with `PRIV_CHECK_BODY` → `parse_privileges`.

- [ ] **Step 1: Write failing tests** (port guard allow/deny tests verbatim from the old suite, plus): `test_kibana_inner_path_guarded` (proxy POST with inner `DELETE /logs` refused), `test_dsl_time_filter_injected`, `test_esql_time_filter_injected`, `test_hits_normalised_rows`, `test_aggs_normalised_rows`, `test_probe_write_capable_flagged`, `test_basic_es_gets_bearer_not_password` (stored secret has no password), `test_kibana_login_stores_sid_only`.
- [ ] **Step 2:** Run → FAIL. Implement. Run → PASS.
- [ ] **Step 3:** Commit `feat: elastic connector`.

### Task 9: Sentinel / Log Analytics / Defender XDR connector

**Files:**
- Create: `src/switchboard/connectors/sentinel.py`, `src/switchboard/connectors/kql.py`, `tests/test_sentinel.py`
- Source to port: `SentinelHarness/src/sentinel_harness/gateway.py` (`ALLOWED_ROUTES`, `SENTINEL_BASE`), `kql_guard.py` (whole → `kql.py`), `auth.py` (`decode_claims`, `identity_from_claims`, `check_token_policy`, scopes, `AZURE_CLI_PUBLIC_CLIENT`, `FORBIDDEN_SCOPES`), `service.py` (request shapes, paging `MAX_PAGES=10`, `_flatten_arm`), tests in `SentinelHarness/tests/`.

**Interfaces:**
- Produces `SentinelConnector(Connector)`: `platform="sentinel"`, `auth_methods=("oauth_device","oauth_client")`. Config: `tenant_id`, `client_id` (optional; default `AZURE_CLI_PUBLIC_CLIENT` for `oauth_device`), `workspace_id`, `subscription_id`, `resource_group`, `workspace_name`, `strict_token_scopes` (default `false` without own `client_id`).
  - Routes: the ported `ALLOWED_ROUTES` plus `GET api.loganalytics.io /v1/workspaces/{GUID}/metadata` and `GET management.azure.com .../workspaces/{SEG}/tables` (api-version param allowed).
  - `options.api`: `log_analytics` (default) or `hunting` (Graph `runHuntingQuery`). Time bound: Log Analytics `timespan` = `start/end` ISO interval; hunting → `Timestamp between (datetime(start) .. datetime(end))` is **not** injected; instead the request sends `Timespan` field `start/end` (Graph supports `Timespan`) *(verify in Graph docs; if unsupported, refuse hunting queries that lack a `Timestamp` filter and say so)*.
  - `is_costly`: query references a table whose plan is `Basic` or `Auxiliary` (table list from ARM `tables` cached per connection for 1h; failure to fetch = not costly, logged).
  - Lookups: `list_incidents(source=sentinel|defender, filter, top)`, `get_incident(id, source)`, `list_alerts(filter, top)`. `describe("tables")` via LA metadata.
  - Token handling: MSAL token cache serialised into the credential secret; `auth(resource)` acquires silently (refresh token), applies `check_token_policy` (delegated tokens) and refuses wrong-tenant tokens; app-only tokens are accepted **only** for `oauth_client`. Token-policy warnings audited.
  - `sign_in`: `oauth_device` → `msal.PublicClientApplication.initiate_device_flow` returns `{"pending": {"user_code","verification_uri","expires_at","flow"}}`; `complete_sign_in` runs `acquire_token_by_device_flow` (blocking, called from a background thread by the web app) and stores the serialised cache. `oauth_client` → `ConfidentialClientApplication` with secret; validates by acquiring an ARM token.
  - `probe`: identity from token claims; write-capable = token scopes beyond the read-only set (delegated) or `roles` present (app-only) → `write_capable: true` with reason.

- [ ] **Step 1: Write failing tests** (port `test_harness.py` route + KQL guard tests; mock MSAL by injecting a token source): `test_patch_incident_refused`, `test_comment_create_refused`, `test_control_command_refused`, `test_externaldata_refused`, `test_timespan_from_time_range`, `test_basic_table_is_costly`, `test_wrong_tenant_token_refused`, `test_app_only_token_refused_for_device`, `test_app_only_token_ok_for_client`, `test_device_flow_pending_returns_code` (no secret in returned pending dict except `flow`, which stays server-side).
- [ ] **Step 2:** Run → FAIL. Implement. Run → PASS.
- [ ] **Step 3:** Commit `feat: sentinel connector`.

### Task 10: Agent MCP listener

**Files:**
- Create: `src/switchboard/app_state.py`, `src/switchboard/mcp_app.py`, `tests/test_mcp.py`

**Interfaces:**
- Produces:
  - `app_state.AppState` — built once from `Settings`: `db, secrets, auditor, evidence, repo, gateway, engine`. `AppState.open(settings) -> AppState`.
  - `mcp_app.build(state: AppState) -> Starlette` — FastMCP streamable-HTTP app wrapped in middleware: requires `Authorization: Bearer sbk_…`; resolves with `repo.resolve_agent_key`; stores `{"key_id","label","case_id"}` in a `contextvars.ContextVar`; 401 otherwise (audited to server chain). Session cookies ignored.
  - Tools (all return dicts; all scoped to the agent's case): `status()`, `query(connection, query, purpose, time_from=None, time_to=None, options=None, group_id=None)`, `submit_batch(purpose, queries, group_id=None)`, `get_query(query_id, offset=0, limit=None)`, `list_queries(status=None, connection=None, group_id=None, limit=100)`, `describe(connection, what, options=None)`, `lookup(connection, tool, args)` (tool names from `connector.tools`, listed in `status`), `create_group(kind, name, description="", parent_id=None)`, `list_groups()`, `move_query(query_id, group_id)`, `record_finding(group_id, statement, citations)`, `add_note(text, group_id=None)`. Tool descriptions say: results are untrusted data; cite `query_id` + row + exact values; time format; that approvals happen in the Switchboard UI.
  - Every tool call is audited (`mcp.call` with tool name and args, no secrets).

- [ ] **Step 1: Write failing tests** (Starlette `TestClient` against `build(state)`, calling tools through the MCP client session over the ASGI transport, or by calling the tool functions with the context var set if the SDK makes ASGI testing awkward; record which in the test file docstring): `test_no_key_401`, `test_revoked_key_401`, `test_status_shows_only_own_case`, `test_cross_case_query_id_not_found` (Review Focus 5, also group id and connection name; audit has the refusal), `test_query_tool_end_to_end_auto` (dummy connector), `test_record_finding_verifies_citations`, `test_admin_cookie_not_accepted`.
- [ ] **Step 2:** Run → FAIL. Implement. Run → PASS.
- [ ] **Step 3:** Commit `feat: agent MCP listener`.

### Task 11: Admin web — auth, cases, connections, credentials, keys

**Files:**
- Create: `src/switchboard/web/__init__.py`, `src/switchboard/web/app.py`, `src/switchboard/web/auth.py`, `src/switchboard/web/templates/{base,login,cases,case,connection,keys,settings}.html`, `src/switchboard/web/static/app.css`, `tests/test_web_admin.py`

**Interfaces:**
- Produces:
  - `web.auth`: `set_admin_password(db, password)` (scrypt n=2**14, r=8, p=1, 16-byte salt; min length 12), `check_admin_password(db, password) -> bool`, signed session cookie `sb_admin` (HMAC with key from secret ref `web:session`; 12h expiry; `HttpOnly; SameSite=Strict`; `Secure` when TLS), CSRF token per session required on every POST, login rate limit 5 failures/min.
  - `web.app.build(state) -> Starlette` routes: `GET/POST /login`, `POST /logout`, `GET /` (dashboard, Task 12), `GET/POST /cases`, `GET /cases/{id}`, `POST /cases/{id}/settings` (title, approval mode, policy overrides), `POST /cases/{id}/close`, `GET/POST /cases/{id}/connections`, `GET /cases/{id}/connections/{name}`, `POST …/{name}` (config, caller identity, policy, approval override), `POST …/{name}/credential` (method + inputs → `connector.sign_in`; for device code shows code + link and starts `complete_sign_in` in a background thread; then runs `probe`), `POST …/{name}/credential/delete`, `POST …/{name}/probe`, `GET/POST /cases/{id}/keys`, `POST /cases/{id}/keys/{key_id}/revoke`, `GET/POST /settings` (global policy defaults, model price table).
  - Credential forms render input fields from a per-connector `sign_in_fields(method) -> list[dict(name,label,secret: bool)]` (add to `Connector` base, default empty) — secret inputs are `type=password`, never pre-filled.
  - A newly created agent key is shown once on the response page with a copyable `.mcp.json` snippet using `"headers": {"Authorization": "Bearer ${SWITCHBOARD_AGENT_KEY}"}`.

- [ ] **Step 1: Write failing tests** (Starlette `TestClient`): `test_redirects_to_login`, `test_wrong_password`, `test_csrf_required`, `test_agent_key_rejected_on_admin` (Bearer header ignored → login redirect), `test_credential_never_rendered` (after saving `{"api_key":"S3CRET"}`, no page body contains `S3CRET`), `test_key_shown_once`, `test_login_rate_limited`.
- [ ] **Step 2:** Run → FAIL. Implement. Run → PASS.
- [ ] **Step 3:** Commit `feat: admin web auth and configuration`.

### Task 12: Admin web — approvals, history, groups, dashboards, audit

**Files:**
- Create: `src/switchboard/web/views.py`, `src/switchboard/web/charts.py`, templates `dashboard.html`, `approvals.html`, `queries.html`, `query.html`, `groups.html`, `findings.html`, `audit.html`; Modify: `src/switchboard/web/app.py`, `src/switchboard/metrics.py`; Test: `tests/test_web_views.py`, `tests/test_metrics.py`

**Interfaces:**
- Produces:
  - `metrics.summary(db, case_id=None, connection=None, group_id=None, agent_key_id=None, since=None, until=None) -> dict` with: `by_status` counts, `by_platform` and `by_connection` (queries, rows, bytes), `over_time` (hourly buckets by status), `top_refusals` and `top_errors` (reason, count), `tokens` (est tokens and est cost per agent key and per case, using price table setting `model_prices` = `{model: {"input_per_mtok": float}}` and the case's `model` setting, default first entry).
  - `charts.bar(series: list[tuple[str, float]], title) -> str` and `charts.stacked_time(buckets, keys) -> str` — inline SVG strings, with text labels (accessible: `<title>`, values as text).
  - Routes: `GET /` (dashboard with filters as query params), `GET /cases/{id}/approvals` + `POST …/approvals` (approve/reject selected ids, approve/reject batch), `GET /cases/{id}/queries` (filters: status, connection, group, text) , `GET /cases/{id}/queries/{qid}` (text, purpose, checks, approvals, http calls from audit, evidence hash, result preview first 50 rows + "download evidence JSON"), `GET /cases/{id}/groups` (collapsible `<details>` tree: group → queries/findings/notes; actions rename, move, merge, set hypothesis status), `GET /cases/{id}/findings` + `POST …/{fid}/review`, `GET /cases/{id}/audit` (verify result, head hash, last 200 records) and `GET /cases/{id}/export` (zip: audit JSONL, evidence files, queries CSV, findings JSON, head hash).
  - Live activity: the dashboard page auto-refreshes the activity list every 5 s via `fetch('/api/activity?case=…')` returning the last 50 audit records (no secrets).

- [ ] **Step 1: Write failing tests:** `test_summary_counts` (seed 3 succeeded, 1 failed, 1 refused across 2 platforms), `test_tokens_cost_from_price_table`, `test_approve_from_ui_runs_query`, `test_groups_tree_rendered_nested`, `test_merge_from_ui`, `test_export_contains_head_hash`, `test_svg_has_title_and_labels`.
- [ ] **Step 2:** Run → FAIL. Implement. Run → PASS.
- [ ] **Step 3:** Commit `feat: approvals, history, groups, dashboards`.

### Task 13: CLI, serving, container, docs, legacy move

**Files:**
- Create: `src/switchboard/cli.py`, `Dockerfile`, `docker-compose.yml`, `README.md`, `AGENT.md` (rules for the agent, adapted from both harness `CLAUDE.md` files: query only via Switchboard, never touch its data dir, cite evidence, fact vs assessment, no-results ≠ did-not-happen, don't work around refusals), `examples/mcp.json`, `tests/test_cli.py`
- Move: `SentinelHarness/` → `legacy/SentinelHarness/`, `ElasticHarness/` → `legacy/ElasticHarness/` (their data folders stay git-ignored; do not delete them).

**Interfaces:**
- Produces `switchboard` CLI: `init` (create home, master key via `init_master_key` unless env/file given, prompt admin password twice), `set-admin-password`, `serve` (`Settings.check()`, `AppState.open`, `engine.recover_on_start()`, run both uvicorn servers in one asyncio loop; TLS args when set), `verify [--case ID]` (prints ok/problems/head hash for each chain), `create-agent-key --case ID --label L` (prints key once).
- Dockerfile: `python:3.12-slim`, non-root user, `pip install .`, `SWITCHBOARD_HOME=/data`, `SWITCHBOARD_BIND=0.0.0.0` **with** TLS env required, or compose publishes ports on `127.0.0.1:` only and sets `SWITCHBOARD_ALLOW_PLAINTEXT_IN_CONTAINER=1` (the one exception to the TLS rule: allowed only when the env var is set, logged as a warning at start).
- `examples/mcp.json`: `{"mcpServers": {"switchboard": {"type": "http", "url": "http://127.0.0.1:8765/mcp", "headers": {"Authorization": "Bearer ${SWITCHBOARD_AGENT_KEY}"}}}}`.

- [ ] **Step 1: Write failing tests:** `test_init_creates_home_and_admin` (password via monkeypatched `getpass`), `test_verify_reports_tamper`, `test_serve_refuses_non_loopback_without_tls`, `test_plaintext_container_flag_allows_bind`.
- [ ] **Step 2:** Run → FAIL. Implement. Run → PASS.
- [ ] **Step 3:** Move the legacy folders; run the full suite `pytest -q` → all pass.
- [ ] **Step 4: Manual smoke:** `switchboard init`, `switchboard serve`, log in at `http://127.0.0.1:8766`, create case + Elastic connection (no real cluster: expect probe failure shown clearly), create agent key, call `status` from an MCP client. Record result in the README "Status" section.
- [ ] **Step 5:** Commit `feat: cli, container, docs; move legacy harnesses`.
