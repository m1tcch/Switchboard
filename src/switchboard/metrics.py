"""Token estimates and dashboard aggregations."""

from __future__ import annotations

import json
import math
from typing import Any

from .util import utcnow


def estimate_tokens(obj: Any) -> int:
    """Estimate only: characters of the JSON tool response / 4."""
    text = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False, default=str)
    return math.ceil(len(text) / 4)


def record_usage(db, case_id: str, agent_key_id: int | None, tool: str, tokens: int,
                 query_id: str | None = None) -> None:
    with db.tx() as c:
        c.execute("INSERT INTO usage(case_id, agent_key_id, tool, query_id, est_tokens, ts) VALUES(?,?,?,?,?,?)",
                  (case_id, agent_key_id, tool, query_id, tokens, utcnow()))

# USD per million input tokens; agent responses are input to the model. Editable in Settings.
DEFAULT_PRICES = {"claude-opus": {"input_per_mtok": 5.0}, "claude-sonnet": {"input_per_mtok": 3.0},
                  "claude-haiku": {"input_per_mtok": 1.0}}
