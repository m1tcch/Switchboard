"""Content-addressed, read-only evidence store, encrypted at rest with a key per case.

home/evidence/<case>/<sha256>.enc = 12-byte nonce + AES-256-GCM(case key, canonical JSON, aad=case:sha). The name is
still the SHA-256 of the plaintext, so citations and exports keep the same hashes. Each case key lives in the secret
store (evkey:<case>); deleting it on purge makes any leftover copy of that case's evidence unreadable.
Plain <sha256>.json files written by versions before 0.5 are encrypted at start (encrypt_existing).
"""

from __future__ import annotations

import base64
import json
import os
import threading
import re
import stat
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .util import SwitchboardError, canonical_json, sha256_hex

_SHA = re.compile(r"^[0-9a-f]{64}$")
_CASE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class EvidenceError(SwitchboardError):
    pass


class EvidenceStore:
    def __init__(self, root: Path, secrets=None):
        self.root = Path(root)
        self.secrets = secrets  # shortcut: None stores plain JSON (tests of other parts only); the server always passes it
        self._key_lock = threading.Lock()  # the first saves of a new case run in parallel: one key, not several

    def _dir(self, case_id: str) -> Path:
        if not _CASE.match(case_id or ""):
            raise EvidenceError("Malformed case id.")
        return self.root / case_id

    def _check(self, case_id: str, sha: str) -> Path:
        if not _SHA.match(sha or ""):
            raise EvidenceError("Malformed evidence hash.")
        return self._dir(case_id)

    def _key(self, case_id: str, create: bool) -> AESGCM | None:
        ref = f"evkey:{case_id}"
        with self._key_lock:
            k = self.secrets.get(ref)
            if k is None:
                if not create:
                    return None
                k = {"k": base64.b64encode(os.urandom(32)).decode()}
                self.secrets.put(ref, k)
        return AESGCM(base64.b64decode(k["k"]))

    def save(self, case_id: str, doc: dict) -> str:
        data = canonical_json(doc)
        sha = sha256_hex(data)
        d = self._check(case_id, sha)
        enc, plain = d / f"{sha}.enc", d / f"{sha}.json"
        if enc.exists() or plain.exists():
            return sha
        d.mkdir(parents=True, exist_ok=True)
        if self.secrets is None:
            path, body = plain, data
        else:
            nonce = os.urandom(12)
            path, body = enc, nonce + self._key(case_id, True).encrypt(nonce, data, f"{case_id}:{sha}".encode())
        tmp = path.with_suffix(".tmp")
        tmp.write_bytes(body)
        os.replace(tmp, path)
        os.chmod(path, stat.S_IREAD)
        return sha

    def raw(self, case_id: str, sha: str) -> bytes:
        """The verified canonical JSON bytes, decrypted."""
        d = self._check(case_id, sha)
        enc, plain = d / f"{sha}.enc", d / f"{sha}.json"
        if enc.exists():
            key = self._key(case_id, False) if self.secrets is not None else None
            if key is None:
                raise EvidenceError(f"Evidence {sha[:12]}… cannot be read: this case's evidence key is gone (purged).")
            blob = enc.read_bytes()
            try:
                data = key.decrypt(blob[:12], blob[12:], f"{case_id}:{sha}".encode())
            except InvalidTag:
                raise EvidenceError(f"Evidence {sha[:12]}… failed its integrity check (altered, or from another "
                                    "case).") from None
        elif plain.exists():
            data = plain.read_bytes()
        else:
            raise EvidenceError(f"Evidence {sha[:12]}… does not exist in this case.")
        if sha256_hex(data) != sha:
            raise EvidenceError(f"Evidence {sha[:12]}… failed its integrity check (file altered).")
        return data

    def load(self, case_id: str, sha: str) -> dict:
        return json.loads(self.raw(case_id, sha))

    def encrypt_existing(self) -> int:
        """Encrypt plain evidence left by versions before 0.5 (run at start). Returns the number of files converted."""
        n = 0
        for f in sorted(self.root.glob("*/*.json")) if self.secrets is not None and self.root.exists() else []:
            case_id, sha = f.parent.name, f.stem
            if not (_CASE.match(case_id) and _SHA.match(sha)):
                continue
            data = f.read_bytes()
            if sha256_hex(data) != sha:
                continue  # altered: leave it in place so the integrity error still shows
            os.chmod(f, stat.S_IWRITE | stat.S_IREAD)
            f.rename(f.with_suffix(".old"))
            self.save(case_id, json.loads(data))
            f.with_suffix(".old").unlink()
            n += 1
        return n

    def purge(self, case_id: str) -> int:
        """Delete every evidence file of the case and its key. Returns the number of files deleted."""
        d = self._dir(case_id)
        n = 0
        for f in d.glob("*") if d.exists() else []:
            os.chmod(f, stat.S_IWRITE | stat.S_IREAD)
            f.unlink()
            n += f.suffix in (".enc", ".json")
        if self.secrets is not None:
            self.secrets.delete(f"evkey:{case_id}")
        return n
