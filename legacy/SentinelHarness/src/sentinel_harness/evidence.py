"""Evidence store: every query / API result is saved verbatim, hashed and made
read-only. Findings can only cite rows that exist in stored evidence."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from .audit import canonical, sha256


class EvidenceError(Exception):
    pass


def rows_hash(columns: list[str], rows: list[dict]) -> str:
    return sha256(canonical({"columns": columns, "rows": rows}))


class EvidenceStore:
    def __init__(self, root: Path):
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, evidence_id: str) -> Path:
        if not evidence_id.startswith("E-") or not evidence_id[2:].isdigit():
            raise EvidenceError(f"Malformed evidence id '{evidence_id}'")
        return self.root / f"{evidence_id}.json"

    def next_id(self) -> str:
        nums = [int(p.stem[2:]) for p in self.root.glob("E-*.json") if p.stem[2:].isdigit()]
        return f"E-{(max(nums) + 1) if nums else 1:04d}"

    def save(self, evidence_id: str, record: dict, columns: list[str], rows: list[dict]) -> dict:
        path = self._path(evidence_id)
        if path.exists():
            raise EvidenceError(f"{evidence_id} already exists")
        digest = rows_hash(columns, rows)
        doc = {
            **record,
            "evidence_id": evidence_id,
            "columns": columns,
            "row_count": len(rows),
            "rows_sha256": digest,
            "rows": rows,
        }
        path.write_bytes(canonical(doc))
        os.chmod(path, stat.S_IREAD)  # read-only
        return {"evidence_id": evidence_id, "row_count": len(rows), "rows_sha256": digest}

    def load(self, evidence_id: str) -> dict:
        path = self._path(evidence_id)
        if not path.exists():
            raise EvidenceError(f"Evidence {evidence_id} does not exist")
        doc = json.loads(path.read_bytes())
        if rows_hash(doc["columns"], doc["rows"]) != doc["rows_sha256"]:
            raise EvidenceError(f"Evidence {evidence_id} failed integrity check (rows altered)")
        return doc

    def all_ids(self) -> list[str]:
        return sorted(p.stem for p in self.root.glob("E-*.json"))
