// Offline checks of the TypeScript client against vectors made with the service's own PHP canonical JSON.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { canonicalReceipt, checkLogRootSlhDsa, verifyReceipt } from "../index.js";

const v = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8"));
const clone = x => JSON.parse(JSON.stringify(x));

test("canonical receipt equals the PHP bytes (non-ASCII, U+2028, control characters)", () => {
  assert.equal(canonicalReceipt(v.response.receipt), v.receipt_canon);
});

test("Ed25519, entry_hash and ML-DSA-65 verify", async () => {
  const r = await verifyReceipt(v.response, v.key_doc);
  assert.deepEqual(r, { ok: true, problems: [], ed25519: "ok", postQuantum: "ok" });
});

test("an altered receipt or ML-DSA signature is detected", async () => {
  const a = clone(v.response); a.receipt.status = "DEGRADED";
  assert.equal((await verifyReceipt(a, v.key_doc)).ok, false);
  const b = clone(v.response); b.signature_mldsa = b.signature_mldsa.slice(0, -8) + "AAAAAAA=";
  const rb = await verifyReceipt(b, v.key_doc);
  assert.equal(rb.ok, false);
  assert.equal(rb.postQuantum, "ML-DSA-65 signature does not verify");
});

test("older receipts without ML-DSA still verify", async () => {
  const c = clone(v.response); c.signature_mldsa = null;
  assert.deepEqual(await verifyReceipt(c, v.key_doc), { ok: true, problems: [], ed25519: "ok", postQuantum: "absent" });
});

test("SLH-DSA log root verifies; an altered root is detected", async () => {
  assert.equal(await checkLogRootSlhDsa(v.log_proof, v.key_doc), "ok");
  const d = clone(v.log_proof); d.head.tree_size += 1;
  assert.equal(await checkLogRootSlhDsa(d, v.key_doc), "SLH-DSA signature of the log root does not verify");
});
