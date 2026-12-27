// Simulation balance-delta guard.
//
// Static decoding tells us what a transaction *says* it will do. Simulation
// tells us what it *actually* does, including CPIs from opaque programs and
// Token-2022 side effects. The guard compares both and fails closed when the
// simulated outflow is larger than the decoded one, or when any CPI reaches a
// program outside the allowlist.

import { encodeBase58 } from "./base58.js";
import { createHash } from "node:crypto";
import { canonicalize } from "./jcs.js";
import { parseTransactionInput } from "./wire.js";
import type { MintResolver } from "./mint.js";

export function transactionDigest(tx: Uint8Array | string): string {
  return createHash("sha256").update(typeof tx === "string" ? Buffer.from(tx, "base64") : tx).digest("hex");
}
import type { ResolvedAccount } from "./alt.js";
import { LookupError, parseLookupTableAccount, type LookupTableResolver, type LookupTableState } from "./alt.js";
import { SOL, TOKEN_2022_PROGRAM, TOKEN_PROGRAM, U64_MAX } from "./programs.js";

export interface TokenBalanceDelta {
  account: string;
  mint: string;
  /** Owner before the transaction. */
  owner: string;
  /** Owner after the transaction. A change on an agent account is an authority hijack. */
  postOwner?: string;
  pre: string;
  post: string;
  /** Optional CPI authority-hijack telemetry populated by collectSimulationEvidence when present/changed. */
  delegate?: string | null;
  postDelegate?: string | null;
  delegatedAmount?: string;
  postDelegatedAmount?: string;
  closeAuthority?: string | null;
  postCloseAuthority?: string | null;
  closed?: boolean;
}

export const SIMULATION_TTL_MS = 30_000;

export interface SimulationEvidence {
  transactionDigest: string;
  simulatedAtMs: number;
  /** null when the simulation succeeded. */
  err: unknown;
  /** Agent wallet lamports before and after. */
  lamports?: { pre: string; post: string };
  /** Agent wallet program owner before and after (detects CPI System::Assign hijacks). */
  agentOwner?: { pre: string; post: string };
  tokenBalances: TokenBalanceDelta[];
  /** Every program ID that appeared in inner (CPI) instructions. */
  invokedPrograms: string[];
}

export type SimulationFinding =
  | { ok: true; observed: Map<string, bigint> }
  | { ok: false; code: SimulationCode; detail: string };

export type SimulationCode =
  | "SIM_TX_MISMATCH"
  | "SIM_STALE"
  | "SIM_FAILED"
  | "SIM_MALFORMED"
  | "CPI_UNLISTED_PROGRAM"
  | "SIM_AUTHORITY_CHANGE"
  | "SIM_UNCAPPED_ASSET"
  | "SIM_HIDDEN_OUTFLOW";

const DECIMAL = /^(0|[1-9][0-9]*)$/;

function big(v: unknown): bigint | undefined {
  if (typeof v !== "string" || !DECIMAL.test(v)) return undefined;
  const n = BigInt(v);
  return n <= U64_MAX ? n : undefined;
}

export interface DecodedApproval {
  delegate: string;
  amount: bigint;
}

export interface SimulationCheckInput {
  tx: Uint8Array | string;
  now: number;
  evidence: SimulationEvidence;
  agent: string;
  allowedPrograms: ReadonlySet<string>;
  cappedAssets: ReadonlySet<string>;
  /** Outflow per asset that static decoding found. */
  decoded: ReadonlyMap<string, bigint>;
  /** Lamports the agent is expected to pay beyond decoded transfers (fees, ATA rent). */
  solOverhead: bigint;
  /** When true (opaque program present), the observed outflow becomes the spend. */
  trustObserved: boolean;
  /** Per-source-account decoded spl_approve bindings (sourceTokenAccount -> { delegate, amount }). */
  decodedApprovals?: ReadonlyMap<string, DecodedApproval>;
}

export function checkSimulation(input: SimulationCheckInput): SimulationFinding {
  const { evidence: ev, agent } = input;
  if (typeof ev !== "object" || ev === null || Array.isArray(ev) ||
      !Array.isArray(ev.tokenBalances) || !Array.isArray(ev.invokedPrograms)) {
    return { ok: false, code: "SIM_MALFORMED", detail: "simulation evidence is missing required fields" };
  }
  if (ev.transactionDigest !== transactionDigest(input.tx)) {
    return { ok: false, code: "SIM_TX_MISMATCH", detail: "Expected SHA-256 of the full serialized transaction" };
  }
  if (!Number.isSafeInteger(input.now) || !Number.isSafeInteger(ev.simulatedAtMs) ||
      ev.simulatedAtMs > input.now || input.now - ev.simulatedAtMs >= SIMULATION_TTL_MS) {
    return { ok: false, code: "SIM_STALE", detail: "Simulation outside the 30-second freshness window" };
  }
  if (ev.err !== null) return { ok: false, code: "SIM_FAILED", detail: `simulation failed: ${JSON.stringify(ev.err)}` };

  for (const p of ev.invokedPrograms) {
    if (typeof p !== "string" || p.length === 0) {
      return { ok: false, code: "SIM_MALFORMED", detail: "invokedPrograms must contain non-empty program ID strings" };
    }
    if (!input.allowedPrograms.has(p)) {
      return { ok: false, code: "CPI_UNLISTED_PROGRAM", detail: `inner instruction invokes unlisted program ${p}` };
    }
  }

  if (ev.agentOwner !== undefined) {
    if (
      typeof ev.agentOwner !== "object" || ev.agentOwner === null || Array.isArray(ev.agentOwner) ||
      typeof ev.agentOwner.pre !== "string" || typeof ev.agentOwner.post !== "string"
    ) {
      return { ok: false, code: "SIM_MALFORMED", detail: "agentOwner must specify pre and post program IDs" };
    }
    if (ev.agentOwner.pre !== ev.agentOwner.post) {
      return {
        ok: false,
        code: "SIM_AUTHORITY_CHANGE",
        detail: `agent wallet owner changed from ${ev.agentOwner.pre} to ${ev.agentOwner.post}`,
      };
    }
  }

  const observed = new Map<string, bigint>();
  if (input.trustObserved && ev.lamports === undefined) {
    return { ok: false, code: "SIM_MALFORMED", detail: "opaque program simulation requires agent lamports snapshot" };
  }
  if (ev.lamports !== undefined) {
    if (typeof ev.lamports !== "object" || ev.lamports === null || Array.isArray(ev.lamports)) {
      return { ok: false, code: "SIM_MALFORMED", detail: "lamports must be an object with pre and post strings" };
    }
    const pre = big(ev.lamports.pre);
    const post = big(ev.lamports.post);
    if (pre === undefined || post === undefined) {
      return { ok: false, code: "SIM_MALFORMED", detail: "lamport balances must be decimal strings" };
    }
    const out = pre > post ? pre - post : 0n;
    const net = out > input.solOverhead ? out - input.solOverhead : 0n;
    if (net > 0n) observed.set(SOL, net);
  }

  const seenAccounts = new Set<string>();
  for (const b of ev.tokenBalances) {
    if (typeof b !== "object" || b === null || Array.isArray(b) ||
        typeof b.account !== "string" || typeof b.mint !== "string" || typeof b.owner !== "string") {
      return { ok: false, code: "SIM_MALFORMED", detail: "tokenBalances entry is missing required string fields" };
    }
    if (seenAccounts.has(b.account)) {
      return { ok: false, code: "SIM_MALFORMED", detail: `duplicate tokenBalances entry for ${b.account}` };
    }
    seenAccounts.add(b.account);
    const pre = big(b.pre);
    const post = big(b.post);
    if (pre === undefined || post === undefined) {
      return { ok: false, code: "SIM_MALFORMED", detail: `token balance for ${b.account} is not a decimal string` };
    }
    if (b.owner !== agent) continue;
    if (b.closed === true) {
      return {
        ok: false,
        code: "SIM_AUTHORITY_CHANGE",
        detail: `agent token account ${b.account} was closed during simulation`,
      };
    }
    if (b.postOwner !== undefined && b.postOwner !== agent) {
      return {
        ok: false,
        code: "SIM_AUTHORITY_CHANGE",
        detail: `agent token account ${b.account} changes owner to ${b.postOwner}`,
      };
    }
    const expectedApproval = input.decodedApprovals?.get(b.account);
    const delegateChanged =
      b.postDelegate !== undefined &&
      b.postDelegate !== null &&
      b.postDelegate !== b.delegate;
    if (delegateChanged) {
      if (!expectedApproval || expectedApproval.delegate !== b.postDelegate) {
        return {
          ok: false,
          code: "SIM_AUTHORITY_CHANGE",
          detail: `agent token account ${b.account} sets unauthorized delegate ${b.postDelegate}`,
        };
      }
      if (b.postDelegatedAmount === undefined) {
        return {
          ok: false,
          code: "SIM_MALFORMED",
          detail: `agent token account ${b.account} changed delegate without postDelegatedAmount`,
        };
      }
    }
    if (b.postDelegatedAmount !== undefined) {
      const postDel = big(b.postDelegatedAmount);
      const preDel = b.delegatedAmount === undefined ? 0n : big(b.delegatedAmount);
      if (postDel === undefined || preDel === undefined) {
        return { ok: false, code: "SIM_MALFORMED", detail: `delegatedAmount for ${b.account} is not a decimal string` };
      }
      if (postDel === U64_MAX && (delegateChanged || postDel > preDel)) {
        return {
          ok: false,
          code: "SIM_AUTHORITY_CHANGE",
          detail: `agent token account ${b.account} sets unlimited delegated amount`,
        };
      }
      if (delegateChanged || postDel > preDel) {
        const activeDelegate = b.postDelegate ?? b.delegate;
        if (
          typeof activeDelegate !== "string" ||
          !expectedApproval ||
          expectedApproval.delegate !== activeDelegate ||
          postDel > expectedApproval.amount
        ) {
          return {
            ok: false,
            code: "SIM_AUTHORITY_CHANGE",
            detail: `agent token account ${b.account} delegated amount ${postDel} exceeds decoded approval`,
          };
        }
      }
    }
    if (b.postCloseAuthority !== undefined && b.postCloseAuthority !== null && b.postCloseAuthority !== b.closeAuthority) {
      return {
        ok: false,
        code: "SIM_AUTHORITY_CHANGE",
        detail: `agent token account ${b.account} sets close authority to ${b.postCloseAuthority}`,
      };
    }
    if (post >= pre) continue;
    if (!input.cappedAssets.has(b.mint)) {
      return { ok: false, code: "SIM_UNCAPPED_ASSET", detail: `simulation moves uncapped mint ${b.mint}` };
    }
    observed.set(b.mint, (observed.get(b.mint) ?? 0n) + (pre - post));
  }

  if (!input.trustObserved) {
    for (const [asset, amount] of observed) {
      const allowed = input.decoded.get(asset) ?? 0n;
      if (amount > allowed) {
        return {
          ok: false,
          code: "SIM_HIDDEN_OUTFLOW",
          detail: `simulated ${asset} outflow ${amount} exceeds decoded outflow ${allowed}`,
        };
      }
    }
  }
  return { ok: true, observed };
}

// ---------------------------------------------------------------- RPC helpers

function sanitizeRpcUrl(raw: string): string {
  try {
    const u = new URL(raw);
    const hasExtra = (u.pathname !== "" && u.pathname !== "/") || u.search.length > 0 || u.hash.length > 0;
    return `${u.protocol}//${u.host}${hasExtra ? "/[REDACTED]" : ""}`;
  } catch {
    return "[REDACTED_URL]";
  }
}

function redactRpcError(error: unknown, urls: readonly string[]): Error {
  let msg = error instanceof Error ? error.message : String(error);
  for (const raw of urls) {
    if (!raw || !URL.canParse(raw)) continue;
    const safe = sanitizeRpcUrl(raw);
    const u = new URL(raw);
    msg = msg.split(raw).join(safe);
    msg = msg.split(u.href).join(safe);
    if (u.password) {
      msg = msg.split(u.password).join("[REDACTED]");
      try {
        const dec = decodeURIComponent(u.password);
        if (dec) msg = msg.split(dec).join("[REDACTED]");
      } catch {
        // ignore malformed percent-encoding
      }
    }
    if (u.username) {
      msg = msg.split(u.username).join("[REDACTED]");
      try {
        const dec = decodeURIComponent(u.username);
        if (dec) msg = msg.split(dec).join("[REDACTED]");
      } catch {
        // ignore malformed percent-encoding
      }
    }
    if (u.search) {
      msg = msg.split(u.search).join("?[REDACTED]");
      for (const [, val] of u.searchParams) {
        if (val.length >= 4) msg = msg.split(val).join("[REDACTED]");
      }
    }
    if (u.pathname && u.pathname !== "/") {
      for (const seg of u.pathname.split("/").filter((s) => s.length >= 6)) {
        msg = msg.split(seg).join("[REDACTED]");
      }
    }
  }
  msg = msg.replace(/https?:\/\/[^\s"'<>)\]]+/gi, (m) => sanitizeRpcUrl(m));
  msg = msg.replace(/([?&](?:api[-_]?key|key|token|auth|secret|password|access_token)=)[^&\s"'<>)\]]+/gi, "$1[REDACTED]");
  msg = msg.replace(/(Bearer\s+)\S+/gi, "$1[REDACTED]");
  return new Error(msg);
}

export type FetchLike = (url: string, init: { signal: AbortSignal; method: string; headers: Record<string, string>; body: string }) => Promise<{
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
}>;

export class SolanaRpc {
  private id = 0;
  private readonly urls: string[];
  private readonly timeoutMs: number;
  private readonly quorum: number;
  constructor(
    url: string | readonly string[],
    private readonly fetchImpl: FetchLike = globalThis.fetch as unknown as FetchLike,
    options: { timeoutMs?: number; quorum?: number } = {},
  ) {
    this.urls = (typeof url === "string" ? [url] : [...url]).map(s => s.trim());
    this.timeoutMs = options.timeoutMs ?? 5000;
    this.quorum = options.quorum ?? 1;
    const unique = new Set(this.urls.map(s => URL.canParse(s) ? new URL(s).href.split("#")[0] : s));
    if (unique.size !== this.urls.length || this.urls.includes("") ||
        !Number.isInteger(this.quorum) || this.quorum < 1 || this.quorum > this.urls.length ||
        !Number.isInteger(this.timeoutMs) || this.timeoutMs < 1 || this.timeoutMs > 2147483647) {
      throw new Error("Invalid RPC endpoints, quorum or timeout");
    }
  }

  async call<T>(method: string, params: unknown[]): Promise<T> {
    const id = ++this.id;
    const body = JSON.stringify({ jsonrpc: "2.0", id, method, params });
    const votes = new Map<string, number>();
    let failure: unknown;
    for (const url of this.urls) {
      const controller = new AbortController();
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        const deadline = new Promise<never>((_, reject) => {
          timer = setTimeout(() => {
            reject(new Error("RPC timeout"));
            controller.abort();
          }, this.timeoutMs);
        });
        const result = await Promise.race([this.request<T>(url, method, body, id, controller.signal), deadline]);
        if (this.quorum === 1) return result;
        const key = canonicalize(result);
        const count = (votes.get(key) ?? 0) + 1;
        if (count >= this.quorum) return result;
        votes.set(key, count);
      } catch (error) {
        failure = error;
      } finally {
        clearTimeout(timer);
      }
    }
    if (this.urls.length === 1) throw redactRpcError(failure, this.urls);
    throw new Error("RPC quorum unavailable");
  }

  private async request<T>(url: string, method: string, payload: string, id: number, signal: AbortSignal): Promise<T> {
    const res = await this.fetchImpl(url, {
      signal,
      method: "POST",
      headers: { "content-type": "application/json" },
      body: payload,
    });
    if (!res.ok) throw new Error(`RPC ${method} failed with HTTP ${res.status}`);
    const body = (await res.json()) as { jsonrpc?: unknown; id?: unknown; result?: T; error?: { message?: string } } | null;
    if (!body || typeof body !== "object" || body.jsonrpc !== "2.0" || body.id !== id) {
      throw new Error("Invalid RPC response envelope");
    }
    if (body.error) throw new Error(`RPC ${method} error: ${body.error.message ?? "unknown"}`);
    if (body.result === undefined) throw new Error(`RPC ${method} returned no result`);
    return body.result;
  }
}

interface RpcAccount {
  data: [string, string];
  owner: string;
  lamports: number;
}

function decodeRpcBase64(data: unknown, what: string): Buffer {
  if (!Array.isArray(data) || data.length < 2 || typeof data[0] !== "string" || data[1] !== "base64") {
    throw new Error(`Invalid ${what} encoding`);
  }
  const buf = Buffer.from(data[0], "base64");
  if (buf.toString("base64") !== data[0]) throw new Error(`Non-canonical ${what} base64 encoding`);
  return buf;
}

export function rpcMintResolver(rpc: SolanaRpc): MintResolver {
  return async mint => {
    const { value } = await rpc.call<{ value: RpcAccount | null }>("getAccountInfo",
      [mint, { encoding: "base64", commitment: "confirmed" }]);
    if (!value) return undefined;
    if (!Array.isArray(value.data) || value.data[1] !== "base64") return undefined;
    const data = decodeRpcBase64(value.data, "mint");
    return { owner: value.owner, data };
  };
}

/** Lookup-table resolver backed by getAccountInfo. */
export class RpcLookupResolver implements LookupTableResolver {
  constructor(private readonly rpc: SolanaRpc) {}
  async resolve(tableAddress: string): Promise<LookupTableState | undefined> {
    const res = await this.rpc.call<{ value: RpcAccount | null }>("getAccountInfo", [
      tableAddress,
      { encoding: "base64", commitment: "confirmed" },
    ]);
    if (!res.value) return undefined;
    if (res.value.owner !== "AddressLookupTab1e1111111111111111111111111") {
      throw new LookupError(`${tableAddress} is not owned by the lookup table program`);
    }
    return parseLookupTableAccount(decodeRpcBase64(res.value.data, "lookup table"));
  }
}

interface ParsedTokenAccount {
  mint: string;
  owner: string;
  amount: bigint;
  delegate: string | null;
  delegatedAmount: bigint;
  closeAuthority: string | null;
}

function parseTokenAccount(acc: RpcAccount | null): ParsedTokenAccount | undefined {
  if (!acc || (acc.owner !== TOKEN_PROGRAM && acc.owner !== TOKEN_2022_PROGRAM)) return undefined;
  const data = decodeRpcBase64(acc.data, "token account");
  if (data.length < 165) return undefined;
  const delegateOpt = data.readUInt32LE(72);
  const closeOpt = data.readUInt32LE(129);
  return {
    mint: encodeBase58(data.subarray(0, 32)),
    owner: encodeBase58(data.subarray(32, 64)),
    amount: data.readBigUInt64LE(64),
    delegate: delegateOpt === 1 ? encodeBase58(data.subarray(76, 108)) : null,
    delegatedAmount: data.readBigUInt64LE(121),
    closeAuthority: closeOpt === 1 ? encodeBase58(data.subarray(133, 165)) : null,
  };
}

/**
 * Run simulateTransaction and build SimulationEvidence for the agent wallet
 * and every writable account in the transaction.
 */
export async function collectSimulationEvidence(
  rpc: SolanaRpc,
  txBase64: string,
  agent: string,
  accounts: readonly ResolvedAccount[],
): Promise<SimulationEvidence> {
  parseTransactionInput(txBase64);
  const binding = { transactionDigest: transactionDigest(txBase64), simulatedAtMs: Date.now() };
  const watched = [agent, ...accounts.filter((a) => a.writable && a.address !== agent).map((a) => a.address)];
  const pre = await rpc.call<{ value: (RpcAccount | null)[] }>("getMultipleAccounts", [
    watched,
    { encoding: "base64", commitment: "confirmed" },
  ]);
  const sim = await rpc.call<{
    value: {
      err: unknown;
      accounts: (RpcAccount | null)[] | null;
      innerInstructions?: { instructions: { programIdIndex: number }[] }[] | null;
    };
  }>("simulateTransaction", [
    txBase64,
    {
      encoding: "base64",
      sigVerify: false,
      commitment: "confirmed",
      innerInstructions: true,
      accounts: { encoding: "base64", addresses: watched },
    },
  ]);

  const v = sim.value;
  if (v.err === null && (!Array.isArray(pre.value) || pre.value.length !== watched.length ||
      !Array.isArray(v.accounts) || v.accounts.length !== watched.length)) {
    throw new Error("RPC returned incomplete account snapshots");
  }
  if (v.err !== null) return { ...binding, err: v.err, tokenBalances: [], invokedPrograms: [] };
  const invoked = new Set<string>();
  for (const group of v.innerInstructions ?? []) {
    for (const ix of group.instructions) {
      const addr = accounts[ix.programIdIndex]?.address;
      if (addr === undefined) throw new Error(`inner instruction program index ${ix.programIdIndex} out of range`);
      invoked.add(addr);
    }
  }

  const tokenBalances: TokenBalanceDelta[] = [];
  const postAccounts = v.accounts ?? [];
  for (const [i, address] of watched.entries()) {
    const before = parseTokenAccount(pre.value[i] ?? null);
    if (!before) continue;
    const after = parseTokenAccount(postAccounts[i] ?? null);
    const delta: TokenBalanceDelta = {
      account: address,
      mint: before.mint,
      owner: before.owner,
      postOwner: after?.owner ?? before.owner,
      pre: before.amount.toString(),
      post: (after?.amount ?? 0n).toString(),
    };
    if (!after) {
      delta.closed = true;
    } else {
      if (after.delegate !== before.delegate || after.delegatedAmount > before.delegatedAmount) {
        delta.delegate = before.delegate;
        delta.postDelegate = after.delegate;
        delta.delegatedAmount = before.delegatedAmount.toString();
        delta.postDelegatedAmount = after.delegatedAmount.toString();
      }
      if (after.closeAuthority !== before.closeAuthority) {
        delta.closeAuthority = before.closeAuthority;
        delta.postCloseAuthority = after.closeAuthority;
      }
    }
    tokenBalances.push(delta);
  }

  const agentPre = pre.value[0];
  const agentPost = postAccounts[0];
  const evidence: SimulationEvidence = { ...binding, err: v.err, tokenBalances, invokedPrograms: [...invoked] };
  if (
    agentPre && agentPost &&
    typeof agentPre.owner === "string" && typeof agentPost.owner === "string" &&
    agentPre.owner !== agentPost.owner
  ) {
    evidence.agentOwner = { pre: agentPre.owner, post: agentPost.owner };
  }
  const balance = (account: RpcAccount | null | undefined): string => {
    if (account === null) return "0";
    if (!account || !Number.isSafeInteger(account.lamports) || account.lamports < 0) {
      throw new Error("RPC returned an invalid or imprecise lamport balance");
    }
    return String(account.lamports);
  };
  evidence.lamports = { pre: balance(agentPre), post: balance(agentPost) };
  return evidence;
}
