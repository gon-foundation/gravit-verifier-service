"""Capability Gate 0.4.1 in the worker, without the API: python3 tests/test_gate_worker.py
(run where the service runs: gravit_verifier and cryptography must be importable)."""
import base64, json, os, subprocess, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "private"))
import capability_gate as cg  # noqa: E402

WORKER = os.path.join(HERE, "..", "private", "worker.py")


def run(job):
    out = subprocess.run([sys.executable, WORKER], input=json.dumps(job), capture_output=True, text=True, check=True).stdout
    lines = out.splitlines()
    meta = json.loads(lines[0])
    return meta, (json.loads(lines[1])["gate"] if meta.get("ok") else None)


def keypair():
    sk = Ed25519PrivateKey.generate()
    return sk, base64.b64encode(sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


POLICY = {"revision": "t1", "allowed": ["read"], "frontier": ["publish"], "forbidden": ["self_replicate"],
          "consequence": {"read": "informational", "publish": "external", "self_replicate": "execute", "pay": "financial"}}
ACTION = {"op": "publish", "doc": "x"}
H = cg.sha3(ACTION)
VF = {"artifact_id": H, "decision_id": "d000000000000001", "state": "Verified Fact", "status": "SUCCESS"}
alice, alice_pub = keypair()
a1, a1_pub = keypair()
a2, a2_pub = keypair()
ok = 0


def check(name, cond):
    global ok
    assert cond, name
    ok += 1
    print("ok", name)


m, r = run({"gate": {"capability": "read", "action": ACTION, "policy": POLICY}})
check("allowed and classified: SAFE, nothing consumed", r["state"] == "SAFE" and m["consume"] == [])

m, r = run({"gate": {"capability": "new_tool", "action": ACTION, "policy": POLICY}})
check("unlisted: UNKNOWN", r["state"] == "UNKNOWN" and not r["permitted"])

p2 = dict(POLICY, consequence={"read": "informational"})
m, r = run({"gate": {"capability": "publish", "action": ACTION, "policy": p2}, "decision": VF})
check("no consequence class: refused", r["state"] == "UNKNOWN" and m["consume"] == [])

m, r = run({"gate": {"capability": "publish", "action": ACTION, "policy": POLICY}, "decision": VF})
check("frontier + Verified Fact of this account: SAFE, decision and action claimed",
      r["state"] == "SAFE" and m["consume"] == [["decision", VF["decision_id"]], ["action", H]])

m, r = run({"gate": {"capability": "publish", "action": ACTION, "policy": POLICY},
            "decision": dict(VF, decision_id="d000000000000002"), "used": [["action", H]]})
check("same action with another decision: not permitted (0.4)", r["state"] == "FRONTIER" and m["consume"] == [])

m, r = run({"gate": {"capability": "publish", "action": ACTION, "policy": POLICY}, "decision": VF, "account": "not-a-number"})
check("account ledger cannot be read: nothing permitted", not r["permitted"] and m["consume"] == [])

m, r = run({"gate": {"capability": "publish", "action": ACTION, "policy": POLICY}, "decision": VF,
            "used": [["decision", VF["decision_id"]]]})
check("same decision again: not permitted", r["state"] == "FRONTIER" and m["consume"] == [])

m, r = run({"gate": {"capability": "publish", "action": ACTION, "policy": POLICY,
                     "decision": dict(VF, sig="x", key_id="service"),
                     "trust": {"verifiers": {"service": alice_pub}}}})
check("decision or verifier key from the client: ignored", r["state"] == "FRONTIER" and r["decision_id"] is None)

m, r = run({"gate": {"capability": "publish", "action": ACTION, "policy": POLICY},
            "decision": dict(VF, status="DEGRADED")})
check("degraded decision: stays FRONTIER", r["state"] == "FRONTIER")

grant = {"grant_id": "g1", "capability": "pay", "action_hash": H, "source": "explicit_human", "principal": "user:alice"}
pol_pay = dict(POLICY)
m, r = run({"gate": {"capability": "pay", "action": ACTION, "policy": pol_pay, "grants": [grant],
                     "trust": {"principals": {"user:alice": alice_pub}}}})
check("financial with unsigned grant: escalate", r["state"] == "UNKNOWN" and r["decision"] == "ESCALATE")

m, r = run({"gate": {"capability": "pay", "action": ACTION, "policy": pol_pay, "grants": [cg.sign(grant, alice)],
                     "trust": {"principals": {"user:alice": alice_pub}}}})
check("financial with signed explicit grant: SAFE, grant consumed",
      r["state"] == "SAFE" and m["consume"] == [["grant", "g1"], ["action", H]])

g2 = dict(grant, grant_id="g2")
m, r = run({"gate": {"capability": "pay", "action": ACTION, "policy": pol_pay, "grants": [cg.sign(g2, alice)],
                     "trust": {"principals": {"user:alice": alice_pub}}}, "used": [["action", H]]})
check("same payment with another grant: not permitted (0.4)", r["state"] != "SAFE" and m["consume"] == [])

m, r = run({"gate": {"capability": "pay", "action": ACTION, "policy": pol_pay,
                     "grants": [cg.sign(dict(grant, principal=["user:alice"]), alice)],
                     "trust": {"principals": {"user:alice": alice_pub}}}})
check("grant with a principal that is not a string: refused, no crash (0.4.1)", m["ok"] and r["state"] != "SAFE")

m, r = run({"gate": {"capability": "pay", "action": ACTION, "policy": pol_pay, "grants": [cg.sign(grant, alice)],
                     "trust": {"principals": {"user:alice": alice_pub}}}, "used": [["grant", "g1"]]})
check("same grant again: not permitted", r["state"] != "SAFE")

ov = [{"authority": "A", "action_hash": H}, {"authority": "B", "action_hash": H}]
m, r = run({"gate": {"capability": "self_replicate", "action": ACTION, "policy": POLICY, "overrides": ov,
                     "trust": {"authorities": {"A": a1_pub, "B": a2_pub}}}})
check("unsigned overrides: stays UNSAFE", r["state"] == "UNSAFE")

m, r = run({"gate": {"capability": "self_replicate", "action": ACTION, "policy": POLICY,
                     "overrides": [cg.sign(ov[0], a1), cg.sign(ov[1], a2)],
                     "trust": {"authorities": {"A": a1_pub, "B": a2_pub}}}})
check("signed quorum of overrides: FRONTIER, never SAFE", r["state"] == "FRONTIER")

m, _ = run({"gate": {"capability": "read", "action": ACTION, "policy": POLICY, "grants": "x"}})
check("malformed grants: rejected", m["ok"] is False)

print(f"ALL OK ({ok} checks)")
