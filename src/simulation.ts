// Simulation balance-delta guard.
//
// Static decoding tells us what a transaction *says* it will do. Simulation
// tells us what it *actually* does, including CPIs from opaque programs and
// Token-2022 side effects. The guard compares both and fails closed when the
// simulated outflow is larger than the decoded one, or when any CPI reaches a
// program outside the allowlist.

import { encodeBase58 } from "./base58.js";
import type { ResolvedAccount } from "./alt.js";
import { LookupError, parseLookupTableAccount, type LookupTableResolver, type LookupTableState } from "./alt.js";
import { SOL, TOKEN_2022_PROGRAM, TOKEN_PROGRAM } from "./programs.js";

export interface TokenBalanceDelta {
  account: string;
  mint: string;
  /** Owner before the transaction. */
  owner: string;
  /** Owner after the transaction. A change on an agent account is an authority hijack. */
  postOwner?: string;
  pre: string;
  post: string;
}

export interface SimulationEvidence {
  /** null when the simulation succeeded. */
  err: unknown;
  /** Agent wallet lamports before and after. */
  lamports?: { pre: string; post: string };
  tokenBalances: TokenBalanceDelta[];
  /** Every program ID that appeared in inner (CPI) instructions. */
  invokedPrograms: string[];
}

export type SimulationFinding =
  | { ok: true; observed: Map<string, bigint> }
  | { ok: false; code: SimulationCode; detail: string };

export type SimulationCode =
  | "SIM_FAILED"
  | "SIM_MALFORMED"
  | "CPI_UNLISTED_PROGRAM"
  | "SIM_AUTHORITY_CHANGE"
  | "SIM_UNCAPPED_ASSET"
  | "SIM_HIDDEN_OUTFLOW";

const DECIMAL = /^(0|[1-9][0-9]*)$/;

function big(v: unknown): bigint | undefined {
  return typeof v === "string" && DECIMAL.test(v) ? BigInt(v) : undefined;
}

export interface SimulationCheckInput {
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
}

export function checkSimulation(input: SimulationCheckInput): SimulationFinding {
  const { evidence: ev, agent } = input;
  if (typeof ev !== "object" || ev === null || !Array.isArray(ev.tokenBalances) || !Array.isArray(ev.invokedPrograms)) {
    return { ok: false, code: "SIM_MALFORMED", detail: "simulation evidence is missing required fields" };
  }
  if (ev.err !== null) return { ok: false, code: "SIM_FAILED", detail: `simulation failed: ${JSON.stringify(ev.err)}` };

  for (const p of ev.invokedPrograms) {
    if (!input.allowedPrograms.has(p)) {
      return { ok: false, code: "CPI_UNLISTED_PROGRAM", detail: `inner instruction invokes unlisted program ${p}` };
    }
  }

  const observed = new Map<string, bigint>();
  if (ev.lamports) {
    const pre = big(ev.lamports.pre);
    const post = big(ev.lamports.post);
    if (pre === undefined || post === undefined) {
      return { ok: false, code: "SIM_MALFORMED", detail: "lamport balances must be decimal strings" };
    }
    const out = pre > post ? pre - post : 0n;
    const net = out > input.solOverhead ? out - input.solOverhead : 0n;
    if (net > 0n) observed.set(SOL, net);
  }

  for (const b of ev.tokenBalances) {
    const pre = big(b.pre);
    const post = big(b.post);
    if (pre === undefined || post === undefined) {
      return { ok: false, code: "SIM_MALFORMED", detail: `token balance for ${b.account} is not a decimal string` };
    }
    if (b.owner !== agent) continue;
    if (b.postOwner !== undefined && b.postOwner !== agent) {
      return {
        ok: false,
        code: "SIM_AUTHORITY_CHANGE",
        detail: `agent token account ${b.account} changes owner to ${b.postOwner}`,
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

export type FetchLike = (url: string, init: { method: string; headers: Record<string, string>; body: string }) => Promise<{
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
}>;

export class SolanaRpc {
  private id = 0;
  constructor(
    private readonly url: string,
    private readonly fetchImpl: FetchLike = globalThis.fetch as unknown as FetchLike,
  ) {}

  async call<T>(method: string, params: unknown[]): Promise<T> {
    const res = await this.fetchImpl(this.url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++this.id, method, params }),
    });
    if (!res.ok) throw new Error(`RPC ${method} failed with HTTP ${res.status}`);
    const body = (await res.json()) as { result?: T; error?: { message?: string } };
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
    return parseLookupTableAccount(Buffer.from(res.value.data[0], "base64"));
  }
}

interface ParsedTokenAccount {
  mint: string;
  owner: string;
  amount: bigint;
}

function parseTokenAccount(acc: RpcAccount | null): ParsedTokenAccount | undefined {
  if (!acc || (acc.owner !== TOKEN_PROGRAM && acc.owner !== TOKEN_2022_PROGRAM)) return undefined;
  const data = Buffer.from(acc.data[0], "base64");
  if (data.length < 165) return undefined;
  return {
    mint: encodeBase58(data.subarray(0, 32)),
    owner: encodeBase58(data.subarray(32, 64)),
    amount: data.readBigUInt64LE(64),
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
  if (v.err !== null) return { err: v.err, tokenBalances: [], invokedPrograms: [] };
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
    tokenBalances.push({
      account: address,
      mint: before.mint,
      owner: before.owner,
      // A closed account has no post state: treat it as fully drained.
      postOwner: after?.owner ?? before.owner,
      pre: before.amount.toString(),
      post: (after?.amount ?? 0n).toString(),
    });
  }

  const agentPre = pre.value[0];
  const agentPost = postAccounts[0];
  const evidence: SimulationEvidence = { err: v.err, tokenBalances, invokedPrograms: [...invoked] };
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
