// Policy loading and validation. Policies are plain JSON so they can live in
// version control and be reviewed like code. Every amount is a base-10 string
// parsed to BigInt; a float or a number literal is a validation error.

import { isPubkey } from "./base58.js";
import type { Cluster } from "./intent.js";
import { CORE_PROGRAMS, SOL, U64_MAX } from "./programs.js";

export interface AssetCaps {
  perTx: bigint;
  hourly: bigint;
  daily: bigint;
  /** Above this amount (per transaction) a human must approve. */
  holdAbove: bigint;
}

export interface Policy {
  agentWallet: string;
  cluster: Cluster;
  /** Keyed by "SOL" or mint address. Assets missing here cannot be spent. */
  caps: Map<string, AssetCaps>;
  /** Opt-in programs the SDK cannot decode (for example a swap router). */
  extraPrograms: Map<string, string>;
  /** If set, only these recipient wallets are auto-approved. */
  recipientAllowlist: Set<string> | undefined;
  unknownRecipient: "hold" | "reject";
  /** Delegates the agent may approve. Approvals always need a human. */
  approvalDelegates: Set<string>;
  maxPriorityFeeLamports: bigint;
  requireIntent: boolean;
  intentSigners: string[];
  maxIntentTtlMs: number;
  replayWindowMs: number;
  maxAttemptsPerWindow: number;
  holdTtlMs: number;
}

export class PolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PolicyError";
  }
}

function amount(v: unknown, what: string): bigint {
  if (typeof v !== "string" || !/^(0|[1-9][0-9]*)$/.test(v)) {
    throw new PolicyError(`${what} must be a base-10 integer string (got ${JSON.stringify(v)})`);
  }
  const n = BigInt(v);
  if (n > U64_MAX) throw new PolicyError(`${what} exceeds u64`);
  return n;
}

function pubkey(v: unknown, what: string): string {
  if (typeof v !== "string" || !isPubkey(v)) throw new PolicyError(`${what} must be a base58 public key`);
  return v;
}

function int(v: unknown, what: string, fallback: number): number {
  if (v === undefined) return fallback;
  if (!Number.isSafeInteger(v) || (v as number) <= 0) throw new PolicyError(`${what} must be a positive integer`);
  return v as number;
}

const KNOWN_KEYS = new Set([
  "agentWallet",
  "cluster",
  "caps",
  "extraPrograms",
  "recipientAllowlist",
  "unknownRecipient",
  "approvalDelegates",
  "maxPriorityFeeLamports",
  "requireIntent",
  "intentSigners",
  "maxIntentTtlMs",
  "replayWindowMs",
  "maxAttemptsPerWindow",
  "holdTtlMs",
]);

const CAP_KEYS = new Set(["perTx", "hourly", "daily", "holdAbove"]);
const EXTRA_PROGRAM_KEYS = new Set(["programId", "label"]);

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v) as unknown;
  return proto === Object.prototype || proto === null;
}

export function parsePolicy(json: unknown): Policy {
  if (!isPlainObject(json)) throw new PolicyError("policy must be an object");
  const o = json;
  for (const k of Object.keys(o)) {
    // Typos in a security policy should fail loudly, not be ignored.
    if (!KNOWN_KEYS.has(k)) throw new PolicyError(`unknown policy field "${k}"`);
  }

  const cluster = o.cluster ?? "devnet";
  if (typeof cluster !== "string" || !["mainnet-beta", "devnet", "testnet", "localnet"].includes(cluster)) {
    throw new PolicyError("cluster must be mainnet-beta, devnet, testnet or localnet");
  }

  if (!isPlainObject(o.caps)) throw new PolicyError("caps is required and must be an object");
  const caps = new Map<string, AssetCaps>();
  for (const [asset, raw] of Object.entries(o.caps)) {
    if (asset !== SOL) pubkey(asset, `caps key ${asset}`);
    if (!isPlainObject(raw)) throw new PolicyError(`caps.${asset} must be an object`);
    for (const ck of Object.keys(raw)) {
      if (!CAP_KEYS.has(ck)) throw new PolicyError(`unknown cap field "caps.${asset}.${ck}"`);
    }
    const parsed: AssetCaps = {
      perTx: amount(raw.perTx, `caps.${asset}.perTx`),
      hourly: amount(raw.hourly, `caps.${asset}.hourly`),
      daily: amount(raw.daily, `caps.${asset}.daily`),
      holdAbove: amount(raw.holdAbove ?? raw.perTx, `caps.${asset}.holdAbove`),
    };
    if (parsed.perTx > parsed.hourly || parsed.hourly > parsed.daily) {
      throw new PolicyError(`caps.${asset}: expected perTx <= hourly <= daily`);
    }
    caps.set(asset, parsed);
  }

  const extraPrograms = new Map<string, string>();
  if (o.extraPrograms !== undefined) {
    if (!Array.isArray(o.extraPrograms)) throw new PolicyError("extraPrograms must be an array");
    for (const [i, p] of o.extraPrograms.entries()) {
      if (!isPlainObject(p)) throw new PolicyError(`extraPrograms[${i}] must be an object`);
      for (const ek of Object.keys(p)) {
        if (!EXTRA_PROGRAM_KEYS.has(ek)) throw new PolicyError(`unknown extraPrograms field "extraPrograms[${i}].${ek}"`);
      }
      const id = pubkey(p.programId, `extraPrograms[${i}].programId`);
      if (CORE_PROGRAMS.has(id)) throw new PolicyError(`extraPrograms[${i}] is already a core program`);
      if (p.label !== undefined && typeof p.label !== "string") {
        throw new PolicyError(`extraPrograms[${i}].label must be a string`);
      }
      extraPrograms.set(id, typeof p.label === "string" ? p.label : id);
    }
  }

  const list = (v: unknown, what: string): string[] => {
    if (v === undefined) return [];
    if (!Array.isArray(v)) throw new PolicyError(`${what} must be an array`);
    return v.map((x, i) => pubkey(x, `${what}[${i}]`));
  };

  const intentSigners = list(o.intentSigners, "intentSigners");
  if (o.requireIntent !== undefined && typeof o.requireIntent !== "boolean") {
    throw new PolicyError("requireIntent must be a boolean");
  }
  const requireIntent = o.requireIntent === undefined ? intentSigners.length > 0 : o.requireIntent;
  if (requireIntent && intentSigners.length === 0) {
    throw new PolicyError("requireIntent is set but intentSigners is empty");
  }

  const unknownRecipient = o.unknownRecipient ?? "hold";
  if (unknownRecipient !== "hold" && unknownRecipient !== "reject") {
    throw new PolicyError('unknownRecipient must be "hold" or "reject"');
  }

  return {
    agentWallet: pubkey(o.agentWallet, "agentWallet"),
    cluster: cluster as Cluster,
    caps,
    extraPrograms,
    recipientAllowlist: o.recipientAllowlist === undefined ? undefined : new Set(list(o.recipientAllowlist, "recipientAllowlist")),
    unknownRecipient,
    approvalDelegates: new Set(list(o.approvalDelegates, "approvalDelegates")),
    maxPriorityFeeLamports: amount(o.maxPriorityFeeLamports ?? "100000", "maxPriorityFeeLamports"),
    requireIntent,
    intentSigners,
    maxIntentTtlMs: int(o.maxIntentTtlMs, "maxIntentTtlMs", 10 * 60_000),
    replayWindowMs: int(o.replayWindowMs, "replayWindowMs", 60_000),
    maxAttemptsPerWindow: int(o.maxAttemptsPerWindow, "maxAttemptsPerWindow", 5),
    holdTtlMs: int(o.holdTtlMs, "holdTtlMs", 15 * 60_000),
  };
}

/** JSON-safe summary for the MCP quote tool and CLI output. */
export function describePolicy(p: Policy): Record<string, unknown> {
  return {
    agentWallet: p.agentWallet,
    cluster: p.cluster,
    allowedPrograms: [...CORE_PROGRAMS.entries(), ...p.extraPrograms.entries()].map(([id, label]) => ({
      programId: id,
      label,
      decoded: CORE_PROGRAMS.has(id),
    })),
    caps: Object.fromEntries(
      [...p.caps.entries()].map(([k, c]) => [
        k,
        { perTx: `${c.perTx}`, hourly: `${c.hourly}`, daily: `${c.daily}`, holdAbove: `${c.holdAbove}` },
      ]),
    ),
    recipientAllowlist: p.recipientAllowlist ? [...p.recipientAllowlist] : null,
    unknownRecipient: p.unknownRecipient,
    maxPriorityFeeLamports: `${p.maxPriorityFeeLamports}`,
    requireIntent: p.requireIntent,
  };
}
