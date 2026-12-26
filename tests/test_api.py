"""End-to-end test against a running API: python3 tests/test_api.py <base_url> <api_key> <golden_vectors.json>
The Capability Gate part signs test evidence locally, so gravit-verifier (the tag the service runs) and
cryptography must be importable."""
import copy, json, sys
sys.path.insert(0, __import__("os").path.join(__import__("os").path.dirname(__file__), "..", "sdk", "python"))
from gravit_verifier_client import ApiError, Client, verify_export, verify_response

base, key, vectors_path = sys.argv[1:4]
gv = Client(key, base)
vectors = {v["name"]: v for v in json.load(open(vectors_path))}
kd = gv.service_key()
ok = 0
for name in ["committed_two_strong", "result_false_contradicts", "two_keys_one_operator", "no_registry_caps_at_prob"]:
    v = vectors[name]
    art = {"artifact_id": v["name"], "claimed_state": v["claimed_state"], "context": v["context"], "evidence": v["evidence"]}
    res = gv.verify(art, use_test_registry=v["use_registry"])
    got = res["result"]["decision"]
    assert got == v["expected"], f"{name}: decision differs from the golden vector"
    g = res["result"]["graviteron"]
    assert 0.0 <= g["expected"] <= 1.0 and 0.0 <= g["uncertainty"] <= 1.0 and "calibration" in g
    chk = verify_response(res, kd, art)
    assert chk["ok"], (name, chk)
    if kd.get("post_quantum"):
        assert chk["post_quantum"] == "ok", (name, chk)
        bad_pq = copy.deepcopy(res); bad_pq["signature_mldsa"] = bad_pq["signature_mldsa"][:-8] + "AAAAAAA="
        assert not verify_response(bad_pq, kd, art)["ok"], "altered ML-DSA signature must be detected"
    ok += 1
    print(f"{name:32} {got['final_epistemic_state']:26} {got['status']:9} G={g['expected']:.3f} u={g['uncertainty']:.3f} receipt ok")
# tampering is detected
res2 = copy.deepcopy(res); res2["result"]["decision"]["final_epistemic_state"] = "Verified Fact"
assert not verify_response(res2, kd)["ok"]
exp = gv.export()
assert verify_export(exp, kd)["ok"], verify_export(exp, kd)
bad = copy.deepcopy(exp); del bad["entries"][1]
assert not verify_export(bad, kd)["ok"]
print("export:", verify_export(exp, kd)["entries"], "entries, chain ok; deleting one entry is detected")
print("history:", [d["decision_id"] for d in gv.decisions(limit=3)])
print("usage:", gv.usage())
for bad_body, expect in [({"artifact": {"evidence": []}}, 422)]:
    try:
        gv._call("POST", "/verify", bad_body); raise SystemExit("expected an error")
    except ApiError as e:
        assert e.status == expect, e
try:
    Client("gv_" + "0" * 48, base).usage(); raise SystemExit("expected 401")
except ApiError as e:
    assert e.status == 401
# capability gate 0.3: every capability needs a consequence class; a frontier capability needs a
# Verified Fact bound to the action, once; financial actions also need a signed human grant
pol = {"revision": "t1", "allowed": ["read"], "frontier": ["publish", "pay"], "forbidden": ["wipe"],
       "consequence": {"read": "informational", "publish": "external", "pay": "financial", "wipe": "irreversible"}}
assert gv.gate("read", pol, action={"q": 1})["result"]["gate"]["permitted"]
assert not gv.gate("browse", pol, action={"q": 1})["result"]["gate"]["permitted"]
g_unc = gv.gate("read", dict(pol, consequence={"publish": "external"}), action={"q": 1})["result"]["gate"]
assert g_unc["state"] == "UNKNOWN" and not g_unc["permitted"], "a capability without a consequence class must be refused"
assert gv.gate("wipe", pol, action={"q": 1})["result"]["gate"]["state"] == "UNSAFE"
v = vectors["committed_two_strong"]


def verified_for(action_hash):
    """Verify the golden evidence re-signed for this action hash. Signatures bind the artifact_id, so the
    vector's own signatures do not fit another artifact. TEST keys only, derived as in the verifier's
    tools/make_golden.py; they match the service's test registry (tests/golden/registry.json of the tag)."""
    import base64, hashlib
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from gravit_verifier.kernel import EvidenceRecord
    from gravit_verifier.registry import key_id_for, signing_message

    def test_key(name):
        return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"gravit-test-key:" + name.encode()).digest())

    keys = {}
    for n in [f"v{i}" for i in range(1, 11)]:
        sk = test_key(n)
        keys[key_id_for(sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))] = sk
    evidence = []
    for rec in v["evidence"]:
        r = {k: x for k, x in rec.items() if k != "signature"}
        r["signature"] = base64.b64encode(keys[r["key_id"]].sign(signing_message(action_hash, EvidenceRecord(**r)))).decode()
        evidence.append(r)
    art = {"artifact_id": action_hash, "claimed_state": v["claimed_state"], "context": v["context"], "evidence": evidence}
    return gv.verify(art, use_test_registry=v["use_registry"])


run_id = __import__("os").urandom(8).hex()  # decision_ids are deterministic and single use: a fresh action per run
pub = {"op": "publish", "doc": "x", "run": run_id}
g0 = gv.gate("publish", pol, action=pub)["result"]["gate"]
assert g0["state"] == "FRONTIER" and not g0["permitted"]
vr = verified_for(g0["action_hash"])
assert vr["result"]["decision"]["final_epistemic_state"] == "Verified Fact", "golden vector committed_two_strong must reach Verified Fact"
d = vr["receipt"]["decision_id"]
g1 = gv.gate("publish", pol, action=pub, decision_id=d)
assert g1["result"]["gate"]["permitted"] and verify_response(g1, kd)["ok"]
g1_bad = copy.deepcopy(g1); g1_bad["result"]["gate"]["state"] = "UNSAFE"
assert not verify_response(g1_bad, kd)["ok"], "an altered gate result must be detected"
assert not gv.gate("publish", pol, action=pub, decision_id=d)["result"]["gate"]["permitted"], "a decision permits one action once"
assert not gv.gate("publish", pol, action={"op": "publish", "doc": "y", "run": run_id}, decision_id=d)["result"]["gate"]["permitted"]
pay = {"to": "x", "amount": 5, "run": run_id}
gp = gv.gate("pay", pol, action=pay)["result"]["gate"]
dp = verified_for(gp["action_hash"])["receipt"]["decision_id"]
gp1 = gv.gate("pay", pol, action=pay, decision_id=dp)["result"]["gate"]
assert gp1["state"] == "FRONTIER" and not gp1["permitted"], "a financial action needs explicit human authority"
print("gate: consequence class required; frontier permitted once, only for the same action; financial needs a human grant; receipt ok")
assert gv.status()["status"] == "ok"
print(f"ALL OK ({ok} decisions match the golden vectors)")
