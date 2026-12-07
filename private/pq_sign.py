#!/usr/bin/env python3
"""Sign stdin with the service's ML-DSA-65 TEST key; called by the PHP API for each receipt.

stdin:  the canonical JSON of the receipt, exactly the bytes the Ed25519 signature covers.
stdout: one line, the base64 ML-DSA-65 signature (pure mode, empty context).
`pq_sign.py --public` writes data/pq_keys.json and prints it.
"""
import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pq_keys  # noqa: E402

if __name__ == "__main__":
    if sys.argv[1:] == ["--public"]:
        print(json.dumps(pq_keys.public_doc(), indent=1, sort_keys=True))
    else:
        sk, _ = pq_keys.mldsa_key()
        print(base64.b64encode(sk.sign(sys.stdin.buffer.read())).decode())
