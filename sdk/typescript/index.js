// Client for the hosted Gravit Verifier API (Node 18+ and browsers: uses fetch).
// verifyReceipt checks a receipt offline: Ed25519 signature (WebCrypto), entry_hash, and the
// experimental ML-DSA-65 signature if the optional package @noble/post-quantum is installed.
// Checking result_sha256 needs the decision's canonical JSON with Python-formatted floats: use the
// Python client (gravit-verifier-client) for that.
export const DEFAULT_BASE = "https://gravitverifier.space/api/v1";

export class ApiError extends Error {
  constructor(status, message) { super(`${status}: ${message}`); this.status = status; }
}

export class Client {
  constructor(apiKey, baseUrl = DEFAULT_BASE) { this.apiKey = apiKey; this.base = baseUrl.replace(/\/$/, ""); }

  async call(method, path, body) {
    const r = await fetch(this.base + path, {
      method,
      headers: { Authorization: `Bearer ${this.apiKey}`, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new ApiError(r.status, data.error || r.statusText);
    return data;
  }

  /** Decide an artifact: {artifact_id, claimed_state, context, evidence: [...]} */
  verify(artifact, { registry, useTestRegistry = true } = {}) {
    return this.call("POST", "/verify", { artifact, use_test_registry: useTestRegistry, ...(registry ? { registry } : {}) });
  }
  gate(capability, policy, { action, actionHash, decisionId, overrides, grants, trust, context } = {}) {
    return this.call("POST", "/gate", { capability, policy, ...(action ? { action } : {}), ...(actionHash ? { action_hash: actionHash } : {}),
      ...(decisionId ? { decision_id: decisionId } : {}), ...(overrides ? { overrides } : {}), ...(grants ? { grants } : {}),
      ...(trust ? { trust } : {}), ...(context ? { context } : {}) });
  }
  logProof(entryHash) { return this.call("GET", `/log/proof/${entryHash}`); }
  status() { return fetch(this.base + "/status").then(r => r.json()); }
  decisions(limit = 50) { return this.call("GET", `/decisions?limit=${limit}`).then(d => d.decisions); }
  decision(id) { return this.call("GET", `/decisions/${id}`); }
  export(fromSeq = 1) { return this.call("GET", `/export?from_seq=${fromSeq}`); }
  usage() { return this.call("GET", "/usage"); }
  serviceKey() { return fetch(this.base + "/service-key").then(r => r.json()); }
}

async function sha256(bytes) { return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)); }
const hex = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
const unhex = h => Uint8Array.from(h.match(/../g), x => parseInt(x, 16));

/** Check that a receipt is in the public receipt log: the proof (RFC 9162) recomputes the root of the
 *  head. Check the head signature and RFC 3161 tokens with the Python SDK or History Keeper. */
export async function verifyLogInclusion(resp) {
  const { proof: p, head } = resp;
  let fn = p.leaf_index, sn = p.tree_size - 1, r = unhex(p.entry_hash);
  if (fn < 0 || fn > sn) return false;
  for (const h of p.proof.map(unhex)) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = await sha256(new Uint8Array([1, ...h, ...r]));
      if (fn % 2 === 0) while (fn % 2 === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
    } else {
      r = await sha256(new Uint8Array([1, ...r, ...h]));
    }
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && hex(r) === head.root && p.tree_size === head.tree_size;
}

// ---------------------------------------------------------------------------------------------
// Offline receipt checks (SDK 0.3.0)

const b64d = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const utf8 = s => new TextEncoder().encode(s);

/** The exact bytes the service signs: its PHP canonical JSON (sorted keys, no whitespace, unescaped
 *  slashes and Unicode; U+2028 and U+2029 escaped as PHP does). Receipts hold strings and integers. */
export function canonicalReceipt(v) {
  if (Array.isArray(v)) return "[" + v.map(canonicalReceipt).join(",") + "]";
  if (v !== null && typeof v === "object") {
    return "{" + Object.keys(v).sort().map(k => phpString(k) + ":" + canonicalReceipt(v[k])).join(",") + "}";
  }
  if (typeof v === "string") return phpString(v);
  if (typeof v === "number" && !Number.isInteger(v)) throw new Error("receipts hold no fractional numbers");
  return JSON.stringify(v);
}
const phpString = s => JSON.stringify(s).replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");

async function ed25519Ok(publicKeyB64, sigB64, msg) {
  try {
    const key = await crypto.subtle.importKey("raw", b64d(publicKeyB64), { name: "Ed25519" }, false, ["verify"]);
    return (await crypto.subtle.verify("Ed25519", key, b64d(sigB64), msg)) ? "ok" : "signature does not verify";
  } catch (e) {
    return "unsupported";
  }
}

async function noble(path) {
  try { return await import(path); } catch { return null; }
}

/** ML-DSA-65 receipt signature (experimental, TEST key). "ok", "absent", "no key", "unsupported"
 *  (package @noble/post-quantum not installed) or a problem string. */
export async function checkMlDsa(receipt, signatureB64, keyDoc) {
  if (!signatureB64) return "absent";
  const pq = keyDoc?.post_quantum?.receipts;
  if (!pq) return "no key";
  const m = await noble("@noble/post-quantum/ml-dsa.js");
  if (!m) return "unsupported";
  try {
    return m.ml_dsa65.verify(b64d(signatureB64), utf8(canonicalReceipt(receipt)), b64d(pq.public_key)) ? "ok" : "ML-DSA-65 signature does not verify";
  } catch {
    return "ML-DSA-65 signature does not verify";
  }
}

const PQ_FINE = ["ok", "absent", "no key", "unsupported"];

/** Offline check of a /verify, /gate or /decisions/{id} response against a service key document
 *  obtained independently (e.g. pinned). Returns {ok, problems, ed25519, postQuantum}. */
export async function verifyReceipt(response, keyDoc) {
  const problems = [];
  const rc = response.receipt;
  const msg = utf8(canonicalReceipt(rc));
  if (rc.service_key_id !== keyDoc.key_id) problems.push("receipt was signed by a different service key");
  const ed = await ed25519Ok(keyDoc.public_key, response.signature, msg);
  if (ed !== "ok" && ed !== "unsupported") problems.push(ed);
  if (response.entry_hash && hex(await sha256(msg)) !== response.entry_hash) problems.push("entry_hash does not match the receipt");
  const pq = await checkMlDsa(rc, response.signature_mldsa, keyDoc);
  if (!PQ_FINE.includes(pq)) problems.push(pq);
  return { ok: problems.length === 0 && ed === "ok", problems, ed25519: ed, postQuantum: pq };
}

/** SLH-DSA-SHA2-128s signature of the log root in a /log/proof response (experimental, TEST key),
 *  checked if @noble/post-quantum is installed. Message: draft-gravit-gevp-13, Section 10.3. */
export async function checkLogRootSlhDsa(resp, keyDoc) {
  const part = resp.root_slhdsa;
  if (!part) return "absent";
  const pq = keyDoc?.post_quantum?.log_roots;
  if (!pq) return "no key";
  if (part.public_key !== pq.public_key) return "log root signed by a different SLH-DSA key";
  const m = await noble("@noble/post-quantum/slh-dsa.js");
  if (!m) return "unsupported";
  const msg = utf8(["gravit-logroot-v1", part.date, String(resp.head.tree_size), resp.head.root].join("\n"));
  try {
    return m.slh_dsa_sha2_128s.verify(b64d(part.signature), msg, b64d(pq.public_key)) ? "ok" : "SLH-DSA signature of the log root does not verify";
  } catch {
    return "SLH-DSA signature of the log root does not verify";
  }
}
