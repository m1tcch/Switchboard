"""Case export: a zip with a manifest of SHA-256 hashes, signed with the server's Ed25519 key, and optionally an
RFC 3161 timestamp over the manifest from a timestamp authority (SWITCHBOARD_TSA_URL; only the hash is sent).

Check one with `switchboard verify-export FILE.zip`. It verifies the hashes and the signature. For the timestamp
token's own signature chain use `openssl ts -verify -in manifest.tsr -data manifest.json -CAfile <TSA CA>`.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import os
import secrets as pysecrets
import zipfile

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key

from . import __version__
from .util import utcnow

TSA_TRANSPORT = None  # tests swap in a fake timestamp authority
SIGN_REF = "sign:export"
META = {"manifest.json", "manifest.sig", "signing_key.pem", "manifest.tsr"}


# ------------------------------------------------------------------ signing key
def signing_key(secrets, auditor=None) -> Ed25519PrivateKey:
    k = secrets.get(SIGN_REF)
    if k is None:
        priv = Ed25519PrivateKey.generate()
        raw = priv.private_bytes_raw()
        secrets.put(SIGN_REF, {"ed25519": base64.b64encode(raw).decode()})
        if auditor is not None:
            auditor.server().append("export.key_created", "system", {"fingerprint": fingerprint(priv.public_key())})
        return priv
    return Ed25519PrivateKey.from_private_bytes(base64.b64decode(k["ed25519"]))


def _spki(pub) -> bytes:
    return pub.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def fingerprint(pub) -> str:
    return hashlib.sha256(_spki(pub)).hexdigest()


# ------------------------------------------------------------------ RFC 3161, hand-encoded DER
def _der(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    ln = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(ln)]) + ln + body


def _int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 8) // 8 or 1, "big")  # room for a sign bit
    return _der(0x02, b)


SHA256_OID = bytes.fromhex("0609608648016503040201")


def tsa_request(digest: bytes, nonce: int) -> bytes:
    """TimeStampReq { version 1, messageImprint { sha256, digest }, nonce, certReq TRUE }."""
    imprint = _der(0x30, _der(0x30, SHA256_OID + b"\x05\x00") + _der(0x04, digest))
    return _der(0x30, _int(1) + imprint + _int(nonce) + b"\x01\x01\xff")


def _read(buf: bytes, i: int) -> tuple[int, bytes, int]:
    tag, n = buf[i], buf[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n, i = int.from_bytes(buf[i:i + k], "big"), i + k
    return tag, buf[i:i + n], i + n


def tsa_status(resp: bytes) -> int:
    """PKIStatus of a TimeStampResp: 0 granted, 1 granted with modifications, anything else refused."""
    tag, body, _ = _read(resp, 0)
    t2, info, _ = _read(body, 0)
    t3, status, _ = _read(info, 0)
    if (tag, t2, t3) != (0x30, 0x30, 0x02):
        raise ValueError("not a TimeStampResp")
    return int.from_bytes(status, "big")


def timestamp(digest: bytes, url: str) -> bytes:
    with httpx.Client(transport=TSA_TRANSPORT, timeout=20) as c:
        r = c.post(url, content=tsa_request(digest, pysecrets.randbits(63)),
                   headers={"Content-Type": "application/timestamp-query"})
    if r.status_code != 200:
        raise ValueError(f"the timestamp authority answered HTTP {r.status_code}")
    if tsa_status(r.content) not in (0, 1):
        raise ValueError("the timestamp authority refused the request")
    return r.content


# ------------------------------------------------------------------ build and verify
def build(state, cid: str, queries: list[dict], columns: list[str]) -> bytes:
    """The export zip. The caller has already audited case.exported, so the exported log includes it."""
    repo, log = state.repo, state.auditor.for_case(cid)
    case, v = repo.get_case(cid), log.verify()
    files: dict[str, bytes] = {}
    if log.path.exists():
        files["audit.jsonl"] = log.path.read_bytes()
    out = io.StringIO()
    wr = csv.DictWriter(out, fieldnames=columns, extrasaction="ignore")
    wr.writeheader()
    wr.writerows(queries)
    files["queries.csv"] = out.getvalue().encode()
    for name, rows in (("findings.json", repo.list_findings(cid)), ("notes.json", repo.list_notes(cid)),
                       ("groups.json", repo.list_groups(cid))):
        files[name] = json.dumps(rows, indent=2, default=str).encode()
    for sha in sorted({q["evidence_sha256"] for q in queries if q["evidence_sha256"]}):
        files[f"evidence/{sha}.json"] = state.evidence.raw(cid, sha)
    exported_at = utcnow()
    files["head.json"] = json.dumps({"case": case, "exported_at": exported_at, "audit_ok": v["ok"],
                                     "records": v["records"], "head_hash": v["head_hash"],
                                     "problems": v["problems"]}, indent=2, default=str).encode()
    key = signing_key(state.secrets, state.auditor)
    fp = fingerprint(key.public_key())
    manifest = {"format": "switchboard-export/1", "case": cid, "exported_at": exported_at,
                "switchboard_version": __version__, "audit_head_hash": v["head_hash"], "audit_ok": v["ok"],
                "signing_key_fingerprint": fp, "files": {n: hashlib.sha256(b).hexdigest() for n, b in files.items()},
                "notes": []}
    url = os.environ.get("SWITCHBOARD_TSA_URL")
    tsr = None
    if url:
        body = json.dumps({**manifest, "timestamp_authority": url}, indent=2).encode()
        try:
            tsr = timestamp(hashlib.sha256(body).digest(), url)
            manifest["timestamp_authority"] = url
        except (httpx.HTTPError, ValueError, IndexError) as e:
            manifest["notes"].append(f"No trusted timestamp: {url} failed ({e}). The signature still holds.")
    mbytes = json.dumps(manifest, indent=2).encode()  # on success, the same bytes the authority stamped
    files["manifest.json"] = mbytes
    files["manifest.sig"] = base64.b64encode(key.sign(mbytes))
    files["signing_key.pem"] = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    if tsr is not None:
        files["manifest.tsr"] = tsr
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for n, b in files.items():
            z.writestr(n, b)
    state.auditor.server().append("export.signed", "admin", {
        "case_id": cid, "manifest_sha256": hashlib.sha256(mbytes).hexdigest(), "fingerprint": fp,
        "timestamped": tsr is not None})
    return buf.getvalue()


def verify_export(data: bytes, expected_fingerprint: str | None = None) -> dict:
    problems: list[str] = []
    z = zipfile.ZipFile(io.BytesIO(data))
    names = set(z.namelist())
    if not {"manifest.json", "manifest.sig", "signing_key.pem"} <= names:
        return {"ok": False, "problems": ["not a signed Switchboard export (manifest or signature missing)"],
                "fingerprint": None, "timestamped": False}
    mbytes = z.read("manifest.json")
    manifest = json.loads(mbytes)
    pub = load_pem_public_key(z.read("signing_key.pem"))
    fp = fingerprint(pub)
    try:
        pub.verify(base64.b64decode(z.read("manifest.sig")), mbytes)
    except (InvalidSignature, ValueError):
        problems.append("the manifest signature does not match")
    if fp != manifest.get("signing_key_fingerprint"):
        problems.append("the signing key is not the one named in the manifest")
    if expected_fingerprint and fp != expected_fingerprint:
        problems.append(f"signed by key {fp[:16]}…, not the expected {expected_fingerprint[:16]}…")
    listed = manifest.get("files") or {}
    for n, digest in listed.items():
        if n not in names:
            problems.append(f"{n} is listed but missing")
        elif hashlib.sha256(z.read(n)).hexdigest() != digest:
            problems.append(f"{n} does not match its hash")
    for n in sorted(names - set(listed) - META):
        problems.append(f"{n} is not in the manifest")
    stamped = False
    if "manifest.tsr" in names:
        try:
            stamped = tsa_status(z.read("manifest.tsr")) in (0, 1)
        except (ValueError, IndexError):
            problems.append("manifest.tsr is not a timestamp response")
    return {"ok": not problems, "problems": problems, "fingerprint": fp, "timestamped": stamped,
            "case": manifest.get("case"), "exported_at": manifest.get("exported_at"),
            "audit_head_hash": manifest.get("audit_head_hash")}
