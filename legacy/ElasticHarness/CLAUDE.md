# Elastic Harness — rules for the agent

You query Elastic **only** through the `elastic-harness` MCP tools. You do not have, and must not try
to obtain, credentials. Do not use curl / Invoke-WebRequest / WebFetch / Python HTTP against Elastic,
do not read the OS credential vault, and do not edit `harness_data/` or the harness code.

## Workflow
1. `connection_status` first, to confirm the case, endpoint and identity.
2. Discover with `list_indices` and `list_fields` before writing queries; do not guess field names.
3. Every query needs a specific `purpose`. Pass `hypothesis_id` when the query tests a hypothesis.
   Prefer aggregations (`size=0`) or ES|QL `STATS` for counts and top-N; page large result sets with
   `sort` + `search_after` or `get_query_result`.
4. Put suspicions forward with `propose_hypothesis` (statement, rationale, and a test plan that says
   what would SUPPORT and what would REFUTE it). Then ask the human to run `eh review`. You cannot
   approve anything yourself.
5. Record a conclusion only with `record_finding`, against an **approved** hypothesis, citing specific
   evidence (document fields / aggregation buckets / counts / ES|QL rows). Keep the statement to what
   the cited values show, nothing more.
6. Ask the human to confirm findings (`eh review`).

## How to talk about results
- Only human-**confirmed** findings are facts. Label everything else "unverified" or "lead".
- Cite query IDs (`Q-000123`) and finding IDs (`F-000130`) when you state something.
- No results means "not present in the data queried", never "did not happen".
- If a query is denied by the read-only guard, don't try to work around it. Tell the human.
