// OPENGUARD_SOL_INTENT_v1: a small signed statement from an orchestrator
// (or a human) that says "this agent may move at most N of asset A to
// recipient R before time T". The firewall checks every transaction it is
// asked to approve against such an intent.
//
// The SDK only VERIFIES intents. It never takes a private key. Orchestrators
// sign `intentSigningBytes(intent)` with their own Ed25519 signer.

import { createHash, createPublicKey, verify as edVerify } from "node:crypto";
import { decodeBase58, decodePubkey, isPubkey } from "./base58.js";
import { canonicalize } from "./jcs.js";
import { isOnCurve } from "./pda.js";
import { SOL, U64_MAX } from "./programs.js";

export const INTENT_VERSION = "OPENGUARD_SOL_INTENT_v1";
const DOMAIN_TAG = "openguard-solana:intent:v1\n";

export type Cluster = "mainnet-beta" | "devnet" | "testnet" | "localnet";

export interface SolIntent {
  version: typeof INTENT_VERSION;
  kind: "transfer";
  cluster: Cluster;
  /** The agent wallet that will sign the transaction. */
  agent: string;
  sessionId: string;
  /** "SOL" or an SPL mint address. */
  asset: string;
  /** Recipient wallet (for SPL, the owner of the destination token account). */
  recipient: string;
  /** Upper bound on total outflow of `asset`, base units, decimal string. */
  maxAmount: string;
  /** Strictly increasing per signer, decimal string. */
  nonce: string;
  /** Unix epoch milliseconds. */
  notBefore: number;
  expiresAt: number;
}

export interface SignedIntent {
  intent: SolIntent;
  /** Base58 Ed25519 public key of the signer. */
  signer: string;
  /** Base58 64-byte Ed25519 signature over intentSigningBytes(intent). */
  signature: string;
}

export class IntentError extends Error {
  constructor(
    readonly code:
      | "INTENT_SCHEMA"
      | "INTENT_SIGNATURE"
      | "INTENT_UNTRUSTED_SIGNER"
      | "INTENT_NOT_YET_VALID"
      | "INTENT_EXPIRED"
      | "INTENT_TTL_TOO_LONG"
      | "INTENT_NONCE_REPLAY"
      | "INTENT_CLUSTER"
      | "INTENT_AGENT_MISMATCH"
      | "INTENT_SESSION_MISMATCH",
    message: string,
  ) {
    super(message);
    this.name = "IntentError";
  }
}

const DECIMAL = /^(0|[1-9][0-9]{0,19})$/;
const CLUSTERS: readonly Cluster[] = ["mainnet-beta", "devnet", "testnet", "localnet"];
const INTENT_KEYS = [
  "agent",
  "asset",
  "cluster",
  "expiresAt",
  "kind",
  "maxAmount",
  "nonce",
  "notBefore",
  "recipient",
  "sessionId",
  "version",
];

/** Parse a u64 decimal string. Throws on anything else (signs, floats, hex, >u64). */
export function parseU64(text: unknown, what: string): bigint {
  if (typeof text !== "string" || !DECIMAL.test(text)) {
    throw new IntentError("INTENT_SCHEMA", `${what} must be a base-10 integer string`);
  }
  const n = BigInt(text);
  if (n > U64_MAX) throw new IntentError("INTENT_SCHEMA", `${what} exceeds u64`);
  return n;
}

export function validateIntentShape(value: unknown): SolIntent {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new IntentError("INTENT_SCHEMA", "intent must be an object");
  }
  const o = value as Record<string, unknown>;
  const keys = Object.keys(o).sort();
  if (keys.join(",") !== INTENT_KEYS.join(",")) {
    throw new IntentError("INTENT_SCHEMA", `intent fields must be exactly: ${INTENT_KEYS.join(", ")}`);
  }
  if (o.version !== INTENT_VERSION) throw new IntentError("INTENT_SCHEMA", "unsupported intent version");
  if (o.kind !== "transfer") throw new IntentError("INTENT_SCHEMA", "only kind=transfer is supported in v0.1");
  if (!CLUSTERS.includes(o.cluster as Cluster)) throw new IntentError("INTENT_SCHEMA", "unknown cluster");
  for (const f of ["agent", "recipient"] as const) {
    if (typeof o[f] !== "string" || !isPubkey(o[f])) {
      throw new IntentError("INTENT_SCHEMA", `${f} must be a base58 public key`);
    }
  }
  if (typeof o.asset !== "string" || (o.asset !== SOL && !isPubkey(o.asset))) {
    throw new IntentError("INTENT_SCHEMA", "asset must be SOL or a mint address");
  }
  if (typeof o.sessionId !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(o.sessionId)) {
    throw new IntentError("INTENT_SCHEMA", "sessionId must be 1-128 safe characters");
  }
  parseU64(o.maxAmount, "maxAmount");
  parseU64(o.nonce, "nonce");
  for (const f of ["notBefore", "expiresAt"] as const) {
    if (!Number.isSafeInteger(o[f]) || (o[f] as number) < 0) {
      throw new IntentError("INTENT_SCHEMA", `${f} must be a non-negative integer (ms)`);
    }
  }
  if ((o.expiresAt as number) <= (o.notBefore as number)) {
    throw new IntentError("INTENT_SCHEMA", "expiresAt must be after notBefore");
  }
  return o as unknown as SolIntent;
}

export function intentSigningBytes(intent: SolIntent): Uint8Array {
  return new TextEncoder().encode(DOMAIN_TAG + canonicalize(intent));
}

export function intentHash(intent: SolIntent): string {
  return createHash("sha256").update(canonicalize(intent)).digest("hex");
}

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ED25519_L = (1n << 252n) + 27742317777372353535851937790883648493n;
// All 8 Ed25519 small-order torsion points (order 1, 2, 4, 8) in canonical 32-byte LE encoding.
const ED25519_SMALL_ORDER = new Set([
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
]);

function isStrictEd25519Point(bytes: Uint8Array): boolean {
  if (!isOnCurve(bytes)) return false;
  return !ED25519_SMALL_ORDER.has(Buffer.from(bytes).toString("hex"));
}

function leBytesToBigInt(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]!);
  return n;
}

export function verifyEd25519(publicKey: string, message: Uint8Array, signature: string): boolean {
  try {
    const raw = decodePubkey(publicKey);
    const sig = decodeBase58(signature);
    if (sig.length !== 64) return false;
    // Strict RFC 8032 + torsion-free check: OpenSSL accepts forged (R=id, S=0) on small-order keys.
    if (!isStrictEd25519Point(raw)) return false;
    if (!isStrictEd25519Point(sig.subarray(0, 32))) return false;
    if (leBytesToBigInt(sig.subarray(32, 64)) >= ED25519_L) return false;
    const key = createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, raw]), format: "der", type: "spki" });
    return edVerify(null, message, key, sig);
  } catch {
    return false;
  }
}

export interface IntentCheckOptions {
  trustedSigners: readonly string[];
  cluster: Cluster;
  agent: string;
  sessionId: string;
  now: number;
  maxTtlMs: number;
  /** Highest nonce already consumed for this signer, if any. */
  lastNonce: bigint | undefined;
}

const ENVELOPE_KEYS = ["intent", "signature", "signer"];

/** Verify signature, trust, time bounds, binding to agent/session, and nonce. */
export function verifySignedIntent(signed: unknown, opts: IntentCheckOptions): SolIntent {
  if (typeof signed !== "object" || signed === null || Array.isArray(signed)) {
    throw new IntentError("INTENT_SCHEMA", "signed intent missing");
  }
  const s = signed as Record<string, unknown>;
  const envKeys = Object.keys(s).sort();
  if (envKeys.join(",") !== ENVELOPE_KEYS.join(",")) {
    throw new IntentError("INTENT_SCHEMA", `signed intent fields must be exactly: ${ENVELOPE_KEYS.join(", ")}`);
  }
  if (typeof s.signer !== "string" || typeof s.signature !== "string") {
    throw new IntentError("INTENT_SCHEMA", "signer and signature are required");
  }
  const intent = validateIntentShape(s.intent);
  if (!opts.trustedSigners.includes(s.signer)) {
    throw new IntentError("INTENT_UNTRUSTED_SIGNER", "intent signer is not in policy.intentSigners");
  }
  if (!verifyEd25519(s.signer, intentSigningBytes(intent), s.signature)) {
    throw new IntentError("INTENT_SIGNATURE", "intent signature does not verify");
  }
  if (intent.cluster !== opts.cluster) throw new IntentError("INTENT_CLUSTER", "intent is for another cluster");
  if (intent.agent !== opts.agent) throw new IntentError("INTENT_AGENT_MISMATCH", "intent names another agent");
  if (intent.sessionId !== opts.sessionId) {
    throw new IntentError("INTENT_SESSION_MISMATCH", "intent belongs to another session");
  }
  if (opts.now < intent.notBefore) throw new IntentError("INTENT_NOT_YET_VALID", "intent is not valid yet");
  if (opts.now >= intent.expiresAt) throw new IntentError("INTENT_EXPIRED", "intent has expired");
  if (intent.expiresAt - intent.notBefore > opts.maxTtlMs) {
    throw new IntentError("INTENT_TTL_TOO_LONG", "intent lifetime exceeds policy.maxIntentTtlMs");
  }
  const nonce = BigInt(intent.nonce);
  if (opts.lastNonce !== undefined && nonce <= opts.lastNonce) {
    throw new IntentError("INTENT_NONCE_REPLAY", `nonce ${nonce} is not above last used ${opts.lastNonce}`);
  }
  return intent;
}
