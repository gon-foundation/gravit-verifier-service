#!/usr/bin/env python3
"""Decide one artifact with the Gravit Verifier; called by the PHP API.

stdin:  the raw API request body, unchanged:
        {"artifact": {...}, "registry": optional {"registry": "<json text>", "signatures": "<text>", "trust_root": "<json text>"},
         "use_test_registry": optional bool, default true}
stdout: line 1: {"ok": true, "request_sha256", "decision_id", "artifact_id", "state", "status", "verifier_version"}
        line 2: the result {"decision": ..., "explanation": ...} as canonical JSON (sorted keys, no whitespace)
        or one line {"ok": false, "error": "..."}. Exit code 0 in both cases; non-zero only on a crash.

With the caller's own registry, the PHP API passes the account's registry state in the file named by
GV_REGISTRY_STATE (never in the request body, which the caller controls):
        {"server_time", "max_skew_seconds", "accepted_serial", "accepted_digest",
         "previous": null or {"registry", "signatures", "trust_root"}}
The worker then requires artifact.context.evaluation_time within max_skew_seconds of server_time,
applies check_registry_update (verifier >= v0.12.0, docs/registry-rollback.md) and judges expiry by
server_time. Line 1 then carries "registry_accept": {"serial", "digest"} when the PHP API must store this registry
as the newest accepted one, or, on a refusal, {"ok": false, "error", "registry_refused": {...}}.
"""
import hashlib
import json
import os
import sys
from pathlib import Path

import gravit_verifier
from gravit_verifier.explain import explain
from gravit_verifier.kernel import EpistemicState, EvidenceRecord, VerificationRequest, VerifierKernel
from gravit_verifier.kernel import parse_utc_timestamp
from gravit_verifier.registry import (RegistryError, TrustRoot, VerifierRegistry, check_registry_update, registry_in_force,
                                     screen_evidence)

sys.path.insert(0, str(Path(__file__).resolve().parent))
from graviteron_evidence import VERSION as GRAVITERON_VERSION, graviteron  # noqa: E402
import capability_gate as cg  # noqa: E402

GATE_VERSION = "capability-gate 0.4.1"

DATA = Path(__file__).resolve().parent / "data"


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def fail(msg):
    print(json.dumps({"ok": False, "error": msg}))
    sys.exit(0)


def request_from(a):
    if not isinstance(a, dict) or not isinstance(a.get("artifact_id"), str) or not a["artifact_id"]:
        fail("artifact.artifact_id must be a non-empty string")
    evidence = a.get("evidence", [])
    if not isinstance(evidence, list) or len(evidence) > 500:
        fail("artifact.evidence must be a list of at most 500 records")
    for i, e in enumerate(evidence):
        if not isinstance(e, dict):
            fail(f"evidence[{i}] must be an object")
    # As in the reference implementation: a Record that lacks a required member is malformed and is
    # excluded from the decision (listed in excluded_evidence); it does not reject the whole request.
    records = [EvidenceRecord.from_json(e) for e in evidence]
    claimed = a.get("claimed_state")
    try:
        state = EpistemicState(claimed) if claimed else None
    except ValueError:
        fail("claimed_state must be one of: " + ", ".join(s.value for s in EpistemicState))
    context = a.get("context", {})
    if not isinstance(context, dict):
        fail("artifact.context must be an object")
    return VerificationRequest(a["artifact_id"], state, records, context)


def graviteron_block(req, registry):
    """Graviteron next to the decision: how strongly the counted evidence supports the claim.

    Counted records are the admissible ones (signed, registered, not revoked) when a registry is
    used, grouped by registry operator; otherwise all records, grouped by verifier_id. Every
    operator is trusted equally: the service has no measured reliability per operator yet, so the
    calibration of this number is not established (see the Graviteron benchmark).
    """
    if registry is not None:
        admissible, _ = screen_evidence(registry, req.artifact_id, req.evidence)
        pairs = [(op, e.result) for e, op in admissible]
    else:
        pairs = [(e.verifier_id, e.result) for e in req.evidence if isinstance(e.verifier_id, str)]  # malformed Records are excluded
    pairs = [(op, r) for op, r in pairs if r is True or r is False or r is None]
    g = graviteron(pairs)
    return {"expected": round(g.expected, 6), "uncertainty": round(g.u, 6), "belief": round(g.b, 6),
            "disbelief": round(g.d, 6), "operators": len({op for op, _ in pairs}),
            "method": f"graviteron {GRAVITERON_VERSION}, equal trust per operator",
            "calibration": "not established: operator reliability is not yet measured for this service"}


def status():
    sys.stdout.write(canon({"ok": True, "verifier_version": gravit_verifier.__version__,
                            "graviteron": GRAVITERON_VERSION, "capability_gate": GATE_VERSION}) + "\n")


def gate(job):
    """Capability Gate 0.4.1 for one action.

    job: {"gate": {"capability", "action" | "action_hash", "policy", "overrides", "grants", "context",
                   "trust": {"principals": {...}, "authorities": {...}}},
          "decision": optional {"artifact_id", "decision_id", "state", "status"} read by the API from this account,
          "used": [[kind, id], ...] decisions and grants this account has already used (from the API's ledger),
          "account": the account id, so the worker can read which actions this account has already run}.

    The decision is never taken from the client: the API looks it up in the account, and this worker
    signs it with a key that exists only for this call, so it is the only verifier the gate trusts.
    Grants and overrides must be signed by the keys the caller lists under trust; any "verifiers"
    in the caller's trust are dropped. An action is permitted once, and a decision or a grant permits
    one action once (0.4): the keys the gate claims, ("action", hash) included, are returned in "consume",
    and the API stores them in the same transaction as the receipt, where a unique key decides a race.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    import base64

    g = job.get("gate") or {}
    if not isinstance(g, dict) or not isinstance(g.get("capability"), str) or not isinstance(g.get("policy"), dict):
        fail('body must be {"capability": str, "action": {...} or "action_hash": str, "policy": {...}}')
    if isinstance(g.get("action_hash"), str):
        h = g["action_hash"]
    elif isinstance(g.get("action"), dict):
        h = cg.sha3(g["action"])
    else:
        fail("action or action_hash is required")
    lists = {}
    for k in ("overrides", "grants"):
        v = g.get(k) or []
        if not isinstance(v, list) or not all(isinstance(i, dict) for i in v):
            fail(f"{k} must be a list of objects")
        lists[k] = v
    t = g.get("trust") or {}
    if not isinstance(t, dict):
        fail("trust must be an object")
    trust = {}
    for role in ("principals", "authorities"):
        keys = t.get(role) or {}
        if not isinstance(keys, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in keys.items()):
            fail(f"trust.{role} must map names to Ed25519 public keys (raw, base64)")
        trust[role] = keys
    context = g.get("context")
    if context is not None and not isinstance(context, dict):
        fail("context must be an object")

    decision = None
    d = job.get("decision")
    if d:
        sk = Ed25519PrivateKey.generate()
        pub = base64.b64encode(sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
        trust["verifiers"] = {"service": pub}
        verified = d.get("state") == "Verified Fact" and d.get("status") == "SUCCESS"
        decision = cg.sign({"action_hash": d.get("artifact_id"), "decision_id": d.get("decision_id"),
                            "state": d.get("state"), "verdict": True if verified else None, "key_id": "service"}, sk)

    account = job.get("account")

    class Recorded(cg.Ledger):
        """Sees what the API passed and what the account's ledger holds; the claim itself is made by the API."""
        consumed = []

        def seen(self, key):
            if super().seen(key):
                return True
            if account is None:
                return False
            import sqlite3
            try:
                con = sqlite3.connect(f"file:{DATA / 'service.sqlite'}?mode=ro", uri=True)
                try:
                    row = con.execute("SELECT 1 FROM gate_used WHERE account_id = ? AND kind = ? AND id = ?",
                                      (int(account), str(key[0]), str(key[1]))).fetchone()
                finally:
                    con.close()
            except (sqlite3.Error, TypeError, ValueError):
                return True  # the ledger cannot be read: treat the key as used, so nothing is permitted
            return row is not None

        def claim(self, keys):
            keys = list(keys)
            if any(self.seen(k) for k in keys):
                return False
            self.consumed = [list(k) for k in keys]
            return True

    ledger = Recorded(tuple(u) for u in job.get("used") or [])
    try:
        rec = cg.evaluate(g["capability"], h, g["policy"], decision, lists["overrides"], lists["grants"],
                          context, trust, ledger)
    except (cg.PolicyError, KeyError, TypeError, ValueError, AttributeError) as e:
        fail(f"policy not accepted: {e}")
    result = canon({"gate": rec})
    meta = {"ok": True, "request_sha256": hashlib.sha256(canon(g).encode()).hexdigest(),
            "decision_id": rec["record_id"][:16], "artifact_id": h, "status": "PERMITTED" if rec["permitted"] else "BLOCKED",
            "state": rec["state"], "verifier_version": GATE_VERSION, "consume": ledger.consumed}
    sys.stdout.write(canon(meta) + "\n" + result + "\n")


def log_proof(q):
    """Inclusion proof of one receipt in the published receipt log (tree of the latest head)."""
    import sqlite3
    from history_keeper import merkle
    size = int(q["tree_size"])
    con = sqlite3.connect(f"file:{DATA / 'service.sqlite'}?mode=ro", uri=True)
    rows = [r[0] for r in con.execute("SELECT entry_hash FROM entries ORDER BY rowid LIMIT ?", (size,))]
    con.close()
    if q["entry_hash"] not in rows:
        fail("this receipt is not yet in the latest published tree head; it will be in the next one")
    i = rows.index(q["entry_hash"])
    leaves = [bytes.fromhex(h) for h in rows]
    sys.stdout.write(canon({"ok": True, "entry_hash": q["entry_hash"], "leaf_index": i, "tree_size": size,
                            "root": merkle.root(leaves).hex(),
                            "proof": [p.hex() for p in merkle.inclusion_proof(leaves, i)]}) + "\n")


def own_registry_checks(registry, artifact):
    """Rollback, expiry and clock checks for the caller's own registry. Returns (registry or None, status, accept)."""
    path = os.environ.get("GV_REGISTRY_STATE")
    if not path:
        fail("registry state unavailable; please try again")
    st = json.loads(Path(path).read_text())
    now = parse_utc_timestamp(st["server_time"])
    ctx = artifact.get("context") if isinstance(artifact, dict) else None
    et = parse_utc_timestamp(ctx.get("evaluation_time")) if isinstance(ctx, dict) else None
    skew = int(st["max_skew_seconds"])
    if et is None:
        fail("with your own registry, artifact.context.evaluation_time is required (UTC, YYYY-MM-DDTHH:MM:SSZ)")
    if abs(et - now) > skew:
        fail(f"artifact.context.evaluation_time differs from the service clock ({st['server_time']}) by more than {skew} seconds")
    previous = None
    if st.get("previous"):
        p = st["previous"]
        previous = VerifierRegistry.from_bytes(p["registry"].encode(), p["signatures"], TrustRoot.from_bytes(p["trust_root"].encode()))
    why = check_registry_update(registry, st.get("accepted_serial"), st.get("accepted_digest"), None, previous)
    if why:
        print(json.dumps({"ok": False, "error": f"registry refused: {why}", "registry_refused": {
            "reason": why, "offered_serial": registry.serial, "offered_digest": registry.digest,
            "accepted_serial": st.get("accepted_serial") if st.get("accepted_serial") is not None
            else (previous.serial if previous else None)}}))
        sys.exit(0)
    if registry_in_force(registry, {"evaluation_time": st["server_time"]}) is None:
        return None, "own_expired", False  # decided as without a registry, as the kernel does
    return registry, "own", True


def main():
    try:
        job = json.load(sys.stdin)
    except ValueError:
        fail("request body is not valid JSON")
    if job.get("status") is True:
        return status()
    if "gate" in job:
        return gate(job)
    if "log_proof" in job:
        return log_proof(job["log_proof"])
    registry = None
    registry_status = "none"  # which registry the decision used: "test" (published test keys), "own" (supplied by the caller), "none"
    try:
        if job.get("registry"):
            registry_status = "own"
            r = job["registry"]
            registry = VerifierRegistry.from_bytes(r["registry"].encode(), r["signatures"],
                                                   TrustRoot.from_bytes(r["trust_root"].encode()))
        elif job.get("use_test_registry", True):
            registry_status = "test"
            registry = VerifierRegistry.from_file(DATA / "test-registry.json",
                                                  TrustRoot.from_file(DATA / "test-trust-root.json"))
    except (RegistryError, KeyError, TypeError, ValueError) as e:
        fail(f"registry not accepted: {e}")
    accept = False
    if registry_status == "own":
        registry, registry_status, accept = own_registry_checks(registry, job.get("artifact"))
    kernel = VerifierKernel(registry)
    for b in json.loads((DATA / "bindings.json").read_text()):
        kernel.load_binding(b)
    req = request_from(job.get("artifact"))
    try:
        d = kernel.verify(req)
    except Exception as e:  # malformed field types inside records
        fail(f"artifact could not be evaluated: {type(e).__name__}: {e}")
    result = canon({"decision": d.to_dict(), "explanation": explain(req, d, kernel),
                    "graviteron": graviteron_block(req, registry)})
    meta = {"ok": True, "request_sha256": hashlib.sha256(canon(job.get("artifact")).encode()).hexdigest(),
            "decision_id": d.decision_id, "artifact_id": d.artifact_id, "status": d.status.value,
            "state": d.final_epistemic_state.value if d.final_epistemic_state else None,
            "verifier_version": gravit_verifier.__version__, "registry_status": registry_status}
    if accept:
        meta["registry_accept"] = {"serial": registry.serial, "digest": registry.digest}
    sys.stdout.write(canon(meta) + "\n" + result + "\n")

if __name__ == "__main__":
    main()
