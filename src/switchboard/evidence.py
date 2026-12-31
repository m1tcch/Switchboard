"""Content-addressed, read-only evidence store: home/evidence/<case>/<sha256>.json."""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

from .util import SwitchboardError, canonical_json, sha256_hex

_SHA = re.compile(r"^[0-9a-f]{64}$")
_CASE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class EvidenceError(SwitchboardError):
    pass


class EvidenceStore:
    def __init__(self, root: Path):
        self.root = Path(root)

    def _path(self, case_id: str, sha: str) -> Path:
        if not _CASE.match(case_id or "") or not _SHA.match(sha or ""):
            raise EvidenceError("Malformed case id or evidence hash.")
        return self.root / case_id / f"{sha}.json"

    def save(self, case_id: str, doc: dict) -> str:
        data = canonical_json(doc)
        sha = sha256_hex(data)
        path = self._path(case_id, sha)
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_bytes(data)
            os.replace(tmp, path)
            os.chmod(path, stat.S_IREAD)
        return sha

    def load(self, case_id: str, sha: str) -> dict:
        path = self._path(case_id, sha)
        if not path.exists():
            raise EvidenceError(f"Evidence {sha[:12]}… does not exist in this case.")
        data = path.read_bytes()
        if sha256_hex(data) != sha:
            raise EvidenceError(f"Evidence {sha[:12]}… failed its integrity check (file altered).")
        return json.loads(data)

    def path(self, case_id: str, sha: str) -> Path:
        return self._path(case_id, sha)
