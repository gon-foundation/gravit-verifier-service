"""Client for the hosted Gravit Verifier API.

    from gravit_verifier_client import Client, verify_response, verify_export
    gv = Client("gv_...")
    res = gv.verify({"artifact_id": "...", "claimed_state": "Verified Fact", "evidence": [...]})
    res["result"]["decision"]["final_epistemic_state"]
    verify_response(res, gv.service_key())      # offline: signature and hashes, no trust in the service needed

Only the standard library is used for HTTP; `cryptography` is needed for the offline checks.
"""
import base64
import hashlib
import json
import urllib.error
import urllib.request

__all__ = ["Client", "ApiError", "canonical", "verify_response", "verify_export"]
__version__ = "0.3.0"
DEFAULT_BASE = "https://gravitverifier.space/api/v1"


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(f"{status}: {message}")
        self.status, self.message = status, message


def canonical(obj):
    """The canonical JSON the service hashes and signs: sorted keys, no whitespace, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class Client:
    def __init__(self, api_key, base_url=DEFAULT_BASE, timeout=30):
        self.api_key, self.base, self.timeout = api_key, base_url.rstrip("/"), timeout

    def _call(self, method, path, body=None):
        data = None if body is None else json.dumps(body, ensure_ascii=False).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Authorization": f"Bearer {self.api_key}",
                                              "Content-Type": "application/json",
                                              "User-Agent": f"gravit-verifier-client/{__version__}"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read().decode()).get("error", e.reason)
            except ValueError:
                msg = e.reason
            raise ApiError(e.code, msg) from None

    def verify(self, artifact, registry=None, use_test_registry=True):
        """Decide an artifact. `registry` = {"registry": json_text, "signatures": text, "trust_root": json_text}."""
        body = {"artifact": artifact, "use_test_registry": use_test_registry}
        if registry:
            body["registry"] = registry
        return self._call("POST", "/verify", body)

    def gate(self, capability, policy, action=None, action_hash=None, decision_id=None, overrides=None,
             grants=None, trust=None, context=None):
        """Capability Gate 0.3: may `capability` be used for this exact action? Fail-closed; only state SAFE permits.
        A frontier capability needs decision_id of a Verified Fact whose artifact_id equals the action hash.
        Grants and overrides must be signed (Ed25519) by keys listed in trust; a decision or grant permits one action once."""
        body = {"capability": capability, "policy": policy}
        for k, v in (("action", action), ("action_hash", action_hash), ("decision_id", decision_id)):
            if v is not None:
                body[k] = v
        for k, v in (("overrides", overrides), ("grants", grants), ("trust", trust), ("context", context)):
            if v:
                body[k] = v
        return self._call("POST", "/gate", body)

    def status(self):
        req = urllib.request.Request(self.base + "/status")
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return json.loads(r.read().decode())

    def log_proof(self, entry_hash):
        """Inclusion proof of one of your receipts in the public receipt log, with the signed,
        independently timestamped tree head. Check it offline with verify_log_proof()."""
        return self._call("GET", f"/log/proof/{entry_hash}")

    def decisions(self, limit=50, before_seq=None):
        q = f"?limit={int(limit)}" + (f"&before_seq={int(before_seq)}" if before_seq else "")
        return self._call("GET", "/decisions" + q)["decisions"]

    def decision(self, decision_id):
        return self._call("GET", f"/decisions/{decision_id}")

    def export(self, from_seq=1):
        return self._call("GET", f"/export?from_seq={int(from_seq)}")

    def usage(self):
        return self._call("GET", "/usage")

    def service_key(self):
        req = urllib.request.Request(self.base + "/service-key")
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return json.loads(r.read().decode())


def _check_signature(receipt, signature_b64, key_doc):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if receipt.get("service_key_id") != key_doc["key_id"]:
        return "receipt was signed by a different service key"
    pk = Ed25519PublicKey.from_public_bytes(base64.b64decode(key_doc["public_key"]))
    try:
        pk.verify(base64.b64decode(signature_b64), canonical(receipt).encode())
    except InvalidSignature:
        return "signature does not verify"
    return None


def _check_mldsa(receipt, signature_b64, key_doc):
    """Second, post-quantum receipt signature (ML-DSA-65, experimental, TEST key). Returns "ok",
    "absent" (older receipt, or none issued), "no key" (key_doc has no post_quantum part),
    "unsupported" (cryptography without ML-DSA, needs >= 46) or a problem string."""
    if not signature_b64:
        return "absent"
    pq = (key_doc.get("post_quantum") or {}).get("receipts")
    if not pq:
        return "no key"
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
    except ImportError:
        return "unsupported"
    try:
        MLDSA65PublicKey.from_public_bytes(base64.b64decode(pq["public_key"])).verify(
            base64.b64decode(signature_b64), canonical(receipt).encode())
    except (InvalidSignature, ValueError):
        return "ML-DSA-65 signature does not verify"
    return "ok"


_PQ_FINE = ("ok", "absent", "no key", "unsupported")


def verify_response(response, key_doc, artifact=None):
    """Offline check of one /verify, /gate or /decisions/{id} response. Returns {"ok": bool, "problems": [...]}."""
    problems = []
    rc = response["receipt"]
    p = _check_signature(rc, response["signature"], key_doc)
    if p:
        problems.append(p)
    if hashlib.sha256(canonical(response["result"]).encode()).hexdigest() != rc["result_sha256"]:
        problems.append("result does not match result_sha256 in the receipt")
    if response.get("entry_hash") and hashlib.sha256(canonical(rc).encode()).hexdigest() != response["entry_hash"]:
        problems.append("entry_hash does not match the receipt")
    res = response["result"]
    # a /gate receipt names the gate record: decision_id is the first 16 hex digits of its record_id
    expected_id = res["gate"]["record_id"][:16] if "gate" in res else res["decision"]["decision_id"]
    if rc["decision_id"] != expected_id:
        problems.append("decision_id differs between receipt and result")
    if artifact is not None and hashlib.sha256(canonical(artifact).encode()).hexdigest() != rc["request_sha256"]:
        problems.append("the artifact you sent does not match request_sha256")
    pq = _check_mldsa(rc, response.get("signature_mldsa"), key_doc)
    if pq not in _PQ_FINE:
        problems.append(pq)
    return {"ok": not problems, "problems": problems, "post_quantum": pq}


def verify_export(export, key_doc=None):
    """Offline check of an /export: every signature, and an unbroken hash chain from the first entry.
    Pass key_doc obtained independently (e.g. pinned) instead of trusting the key inside the export."""
    key_doc = key_doc or export["service_key"]
    problems, prev, pq_counts = [], None, {}
    for i, e in enumerate(export["entries"]):
        rc = e["receipt"]
        p = _check_signature(rc, e["signature"], key_doc)
        if p:
            problems.append(f"entry {i} (seq {rc.get('seq')}): {p}")
        pq = _check_mldsa(rc, e.get("signature_mldsa"), key_doc)
        pq_counts[pq] = pq_counts.get(pq, 0) + 1
        if pq not in _PQ_FINE:
            problems.append(f"entry {i} (seq {rc.get('seq')}): {pq}")
        if rc.get("account") != export["account"]:
            problems.append(f"entry {i}: belongs to another account")
        if prev is not None:
            if rc["prev_entry_hash"] != prev[1] or rc["seq"] != prev[0] + 1:
                problems.append(f"entry {i} (seq {rc['seq']}): chain broken")
        elif rc["seq"] == 1 and rc["prev_entry_hash"] != "0" * 64:
            problems.append("first entry does not start the chain")
        prev = (rc["seq"], hashlib.sha256(canonical(rc).encode()).hexdigest())
    return {"ok": not problems, "entries": len(export["entries"]), "head": prev[1] if prev else None, "problems": problems,
            "post_quantum": pq_counts}



def _node(a, b):
    return hashlib.sha256(b"\x01" + a + b).digest()


def _root_from_proof(leaf, index, size, proof):
    """RFC 9162 section 2.1.3.2. Leaves of the receipt log are the receipts' entry hashes."""
    if not 0 <= index < size:
        return None
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return None
        if fn % 2 == 1 or fn == sn:
            r = _node(p, r)
            if fn % 2 == 0:
                while fn % 2 == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = _node(r, p)
        fn >>= 1
        sn >>= 1
    return r if sn == 0 else None


def verify_log_proof(resp, key_doc):
    """Check that a receipt is in the public log: head signed by the service key, proof recomputes
    the head's root. The RFC 3161 tokens at head_url can be checked with History Keeper."""
    head, pr = resp["head"], resp["proof"]
    sig_err = _check_signature(head, resp["head_signature"], key_doc)
    root = _root_from_proof(bytes.fromhex(pr["entry_hash"]), pr["leaf_index"], pr["tree_size"],
                            [bytes.fromhex(x) for x in pr["proof"]])
    inc_ok = root is not None and root.hex() == head["root"] and pr["tree_size"] == head["tree_size"]
    return {"ok": sig_err is None and inc_ok, "head_signature": sig_err or "ok", "inclusion": inc_ok,
            "time": resp.get("time", {}).get("state"), "root_slhdsa": _check_slhdsa(head, resp.get("root_slhdsa"), key_doc)}


def _check_slhdsa(head, part, key_doc):
    """SLH-DSA-SHA2-128s signature of the log root (experimental, TEST key), checked only if the optional
    package SLH-DSA is installed. Returns "ok", "absent", "no key", "unsupported" or a problem string."""
    if not part:
        return "absent"
    pq = (key_doc.get("post_quantum") or {}).get("log_roots")
    if not pq:
        return "no key"
    if part.get("public_key") != pq["public_key"]:
        return "log root signed by a different SLH-DSA key"
    try:
        import slhdsa
    except ImportError:
        return "unsupported"
    msg = "\n".join(["gravit-logroot-v1", part["date"], str(head["tree_size"]), head["root"]]).encode()
    try:
        ok = slhdsa.PublicKey.from_digest(base64.b64decode(pq["public_key"]), slhdsa.sha2_128s).verify_pure(
            msg, base64.b64decode(part["signature"]), b"")
    except Exception:
        ok = False
    return "ok" if ok else "SLH-DSA signature of the log root does not verify"
