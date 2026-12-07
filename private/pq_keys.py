"""Post-quantum TEST keys of the hosted service (GEVP-13 Section 10, phase P3).

- ML-DSA-65 (FIPS 204): a second signature on every receipt, over the same
  canonical JSON as the Ed25519 signature.
- SLH-DSA-SHA2-128s (FIPS 205): a signature on the daily log root.

Keys are created on first use in data/ (mode 0600) and never leave the server.
They are TEST keys: the hybrid profile is experimental and the root key
ceremony that would make keys production keys has not been held.
data/pq_keys.json holds only the public halves, for the API and /log/keys.json.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path

DATA = Path(__file__).resolve().parent / "data"
STATUS = "test"


def _write_secret(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(base64.b64encode(data) + b"\n")


def _read_secret(path: Path) -> bytes:
    return base64.b64decode(path.read_text().strip())


def key_id(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()[:16]


def mldsa_key():
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

    p = DATA / "service_mldsa.key"
    if not p.exists():
        _write_secret(p, os.urandom(32))
    sk = MLDSA65PrivateKey.from_seed_bytes(_read_secret(p))
    return sk, sk.public_key().public_bytes_raw()


def slhdsa_key():
    import slhdsa

    p = DATA / "service_slhdsa.key"
    if not p.exists():
        _write_secret(p, slhdsa.KeyPair.gen(slhdsa.sha2_128s).digest())
    kp = slhdsa.KeyPair.from_digest(_read_secret(p), slhdsa.sha2_128s)
    return kp, kp.pub.digest()


def public_doc() -> dict:
    """Public halves of both keys; written to data/pq_keys.json for PHP."""
    _, mpk = mldsa_key()
    _, spk = slhdsa_key()
    doc = {
        "status": STATUS,
        "note": "TEST keys of the experimental hybrid profile (draft-gravit-gevp-13, Section 10); not production keys.",
        "receipts": {"algorithm": "ML-DSA-65", "key_id": key_id(mpk), "public_key": base64.b64encode(mpk).decode(),
                     "signs": "the same canonical JSON as the Ed25519 receipt signature; pure mode, empty context"},
        "log_roots": {"algorithm": "SLH-DSA-SHA2-128s", "key_id": key_id(spk), "public_key": base64.b64encode(spk).decode(),
                      "signs": "gravit-logroot-v1, date, tree_size, root: four lines, no trailing line feed; pure mode, empty context"},
    }
    (DATA / "pq_keys.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    return doc
