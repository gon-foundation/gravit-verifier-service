export declare const DEFAULT_BASE: string;
export declare class ApiError extends Error { status: number; }
export interface EvidenceRecord {
  record_id: string; theta: number; result: boolean | null; verifier_id: string; timestamp: string;
  provenance: string; integrity_hash: string; key_id?: string; signature?: string;
}
export interface Artifact {
  artifact_id: string;
  claimed_state?: "Verified Fact" | "Probabilistic Assessment" | "Speculative Claim" | null;
  context?: Record<string, unknown>;
  evidence: EvidenceRecord[];
}
export interface VerifyResponse {
  result: { decision: Record<string, any>; explanation: Record<string, any> };
  receipt: Record<string, any>; signature: string; entry_hash: string;
  /** Experimental ML-DSA-65 signature over the same bytes (TEST key); null for older receipts. */
  signature_mldsa?: string | null;
}
export type PqCheck = "ok" | "absent" | "no key" | "unsupported" | string;
export declare class Client {
  constructor(apiKey: string, baseUrl?: string);
  verify(artifact: Artifact, opts?: { registry?: { registry: string; signatures: string; trust_root: string }; useTestRegistry?: boolean }): Promise<VerifyResponse>;
  decisions(limit?: number): Promise<Array<Record<string, any>>>;
  decision(id: string): Promise<VerifyResponse>;
  export(fromSeq?: number): Promise<Record<string, any>>;
  gate(capability: string, policy: { revision: string; allowed: string[]; frontier: string[]; forbidden: string[]; override_quorum?: number; consequence?: Record<string, string> },
       opts?: { action?: Record<string, unknown>; actionHash?: string; decisionId?: string; overrides?: Array<{ authority: string; action_hash: string; sig: string }>;
                grants?: Array<{ grant_id: string; capability: string; action_hash: string; source: "explicit_human" | "signed_delegation"; principal: string; sig: string }>;
                trust?: { principals?: Record<string, string>; authorities?: Record<string, string> }; context?: Record<string, unknown> }): Promise<VerifyResponse>;
  logProof(entryHash: string): Promise<{ proof: { entry_hash: string; leaf_index: number; tree_size: number; root: string; proof: string[] }; head: Record<string, any>; head_signature: string; time: Record<string, any>; head_url: string }>;
  status(): Promise<{ status: string; verifier_version: string; capability_gate: string; graviteron: string }>;
  usage(): Promise<{ plan: string; plan_until: string | null; month: string; used: number; limit: number }>;
  serviceKey(): Promise<{ key_id: string; public_key: string; algorithm: string; post_quantum?: Record<string, any> }>;
}
export declare function verifyLogInclusion(resp: { proof: Record<string, any>; head: Record<string, any> }): Promise<boolean>;
export declare function canonicalReceipt(receipt: Record<string, any>): string;
export declare function checkMlDsa(receipt: Record<string, any>, signatureB64: string | null | undefined, keyDoc: Record<string, any>): Promise<PqCheck>;
export declare function verifyReceipt(response: VerifyResponse, keyDoc: Record<string, any>): Promise<{ ok: boolean; problems: string[]; ed25519: string; postQuantum: PqCheck }>;
export declare function checkLogRootSlhDsa(resp: { head: Record<string, any>; root_slhdsa?: Record<string, any> | null }, keyDoc: Record<string, any>): Promise<PqCheck>;
