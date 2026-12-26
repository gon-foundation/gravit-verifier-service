"""End-to-end test of registry rollback protection for the caller's own registry (verifier v0.12.0):
python3 tests/test_registry_api.py <base_url> <api_key>

Use a new account for every run (php admin.php account <email> pro): the test leaves the account with
a pinned trust root and an accepted registry that revokes a key, and a later run must not lift that
revocation. Registries and the trust root are built from the TEST keys of the verifier's
tools/make_golden.py (root-1 to root-5, threshold 3). Needs gravit-verifier (v0.12.0) and cryptography."""
import base64
import hashlib
import json
import sys
import time
from datetime import datetime, timedelta, timezone

sys.path.insert(0, __import__("os").path.join(__import__("os").path.dirname(__file__), "..", "sdk", "python"))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402
from gravit_verifier.registry import key_id_for, registry_signing_message  # noqa: E402
from gravit_verifier_client import ApiError, Client  # noqa: E402

base, key = sys.argv[1:3]
gv = Client(key, base)


def test_key(name):
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"gravit-test-key:" + name.encode()).digest())


def raw(sk):
    return sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def doc(o):
    return json.dumps(o, indent=1, sort_keys=True) + "\n"


def trust_root(names):
    return doc({"trust_root_version": 1, "threshold": 3, "root_keys": [
        {"key_id": key_id_for(raw(test_key(n))), "public_key": base64.b64encode(raw(test_key(n))).decode()} for n in names]})


ROOTS = [f"root-{n}" for n in range(1, 6)]
OTHER_ROOTS = [f"root-{n}" for n in range(6, 11)]


def own(serial=None, expires=None, keys=("v1", "v2", "v3"), revoked=(), roots=ROOTS):
    reg = doc({"registry_version": 1, "verifiers": [
        {"key_id": key_id_for(raw(test_key(k))), "public_key": base64.b64encode(raw(test_key(k))).decode(),
         "operator": f"op-{k}", "revoked": k in revoked} for k in keys],
        **({"registry_serial": serial} if serial is not None else {}),
        **({"registry_expires": expires} if expires is not None else {})})
    msg = registry_signing_message(reg.encode())
    sigs = "".join(f"{key_id_for(raw(test_key(r)))} {base64.b64encode(test_key(r).sign(msg)).decode()}\n" for r in roots[:3])
    return {"registry": reg, "signatures": sigs, "trust_root": trust_root(roots)}


def utc(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def call(registry, evaluation_time="now"):
    ctx = {} if evaluation_time is None else {"evaluation_time": utc(datetime.now(timezone.utc)) if evaluation_time == "now" else evaluation_time}
    art = {"artifact_id": f"registry-test-{time.time_ns()}", "claimed_state": "Speculative Claim", "context": ctx, "evidence": []}
    return gv._call("POST", "/verify", {"artifact": art, "registry": registry})


def refused(registry, contains, **kw):
    try:
        call(registry, **kw)
    except ApiError as e:
        assert e.status == 422 and contains in str(e), (contains, e)
        return
    raise SystemExit(f"expected a refusal containing {contains!r}")


s = int(time.time())
ok = 0


def check(name, cond=True):
    global ok
    assert cond, name
    ok += 1
    print("ok", name)


r = call(own(s))
check("own registry with a serial accepted", r["receipt"]["registry_status"] == "own")
refused(own(s - 1), "lower than the accepted serial"); check("older serial refused")
refused(own(s, keys=("v1", "v2", "v3", "v4")), "another registry has the accepted serial"); check("same serial, other content refused")
refused(own(), "no serial"); check("no serial after a serial was accepted refused")
refused(own(s + 1, keys=("v1", "v2")), "a key of the previous registry is missing"); check("successor without a key of the previous registry refused")
r = call(own(s + 1, revoked=("v3",)))
check("newer serial that revokes a key accepted", r["receipt"]["registry_status"] == "own")
refused(own(s + 2), "a revoked key is no longer revoked"); check("lifting a revocation refused")
refused(own(s + 1, revoked=("v3",)), "evaluation_time is required", evaluation_time=None); check("own registry without evaluation_time refused")
past = utc(datetime.now(timezone.utc) - timedelta(hours=1))
refused(own(s + 1, revoked=("v3",)), "differs from the service clock", evaluation_time=past); check("evaluation_time an hour off refused")
r = call(own(s + 3, revoked=("v3",), expires=utc(datetime.now(timezone.utc) - timedelta(minutes=1))))
check("expired registry: decided as without a registry", r["receipt"]["registry_status"] == "own_expired")
r = call(own(s + 1, revoked=("v3",)))
check("expired registry was not stored as accepted", r["receipt"]["registry_status"] == "own")
refused(own(s + 4, roots=OTHER_ROOTS), "trust root is not the one allowed"); check("another trust root refused")
r = gv._call("POST", "/verify", {"artifact": {"artifact_id": "t", "claimed_state": "Speculative Claim", "evidence": []}, "use_test_registry": True})
check("test registry: no evaluation_time needed, marked as test", r["receipt"]["registry_status"] == "test")
print(f"ALL OK ({ok} checks)")
