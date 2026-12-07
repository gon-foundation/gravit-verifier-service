# gravit-verifier-client

```js
import { Client } from "gravit-verifier-client";
const gv = new Client(process.env.GRAVIT_API_KEY);
const res = await gv.verify(artifact);
console.log(res.result.decision.final_epistemic_state, res.result.decision.status);
```

To check receipts and exports offline, use the Python client `gravit-verifier-client`
(`verify_response`, `verify_export`). Licence: Apache-2.0.

## Offline receipt checks (0.3.0)

```js
import { Client, verifyReceipt, checkLogRootSlhDsa } from "gravit-verifier-client";
const keyDoc = await new Client(apiKey).serviceKey();   // better: pin a copy you obtained independently
const res = await new Client(apiKey).verify(artifact);
await verifyReceipt(res, keyDoc);   // { ok, problems, ed25519, postQuantum }
```

`verifyReceipt` checks the Ed25519 signature (WebCrypto) and `entry_hash` of a receipt. Receipts issued
since 7 Dec 2026 also carry `signature_mldsa`, an experimental ML-DSA-65 signature made with a **test**
key (draft-gravit-gevp-13, Section 10). It is checked only if you install the optional package:

    npm install @noble/post-quantum

Without it, `postQuantum` is `"unsupported"` and the Ed25519 result is unaffected. `checkLogRootSlhDsa`
checks the SLH-DSA-SHA2-128s signature of the daily log root in a `logProof` response the same way.
Checking `result_sha256` needs the decision's canonical JSON with Python-formatted floats; use the Python
client for that.
