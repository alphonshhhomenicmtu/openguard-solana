// The firewall: one entry point, three verdicts.
//
//   AutoApprove   the transaction is inside policy; spend is recorded.
//   HoldForHuman  the transaction might be fine, but a person must decide.
//   Reject        the transaction breaks policy or could not be understood.
//
// Fail-closed means every error path ends in Reject. There is no code path
// where an exception, an unknown program, or an unparseable byte produces
// AutoApprove. The firewall never sees, stores, or asks for a private key.

import { createHash, randomUUID } from "node:crypto";
import { AuditLog, type AuditEntry } from "./audit.js";
import { isPubkey } from "./base58.js";
import { LookupError, resolveAccounts, type LookupTableResolver, type ResolvedAccount } from "./alt.js";
import { decodeInstruction, type Action } from "./decoders/index.js";
import { IntentError, intentHash, verifySignedIntent, type SolIntent } from "./intent.js";
import { associatedTokenAddress } from "./pda.js";
import { CORE_PROGRAMS, SOL, U64_MAX, TOKEN_2022_PROGRAM } from "./programs.js";
import { inspectToken2022Mint, type MintResolver } from "./mint.js";
import type { Policy } from "./policy.js";
import { checkSimulation, SIMULATION_TTL_MS, type DecodedApproval, type SimulationEvidence } from "./simulation.js";
import { FirewallState, type HoldItem, type SpendEntry } from "./state.js";
import { decodeTransaction, parseTransactionInput, PACKET_DATA_SIZE, WireError, type DecodedTransaction } from "./wire.js";

export type Verdict = "AutoApprove" | "HoldForHuman" | "Reject";

export interface Reason {
  code: string;
  detail: string;
  instruction?: number;
}

export interface EvaluateRequest {
  /** Serialized transaction: raw bytes or base64. */
  tx: Uint8Array | string;
  sessionId: string;
  intent?: unknown;
  idempotencyKey?: string;
  simulation?: SimulationEvidence;
  /** Evaluate without changing any state (no spend, no nonce, no replay mark). */
  dryRun?: boolean;
  // There is deliberately no `now` field. Time comes only from FirewallOptions.clock,
  // so a caller (or an MCP client) cannot push the clock forward to escape rolling caps.
}

export interface Decision {
  verdict: Verdict;
  reasons: Reason[];
  txHash: string | undefined;
  spend: Record<string, string>;
  holdId: string | undefined;
  intentHash: string | undefined;
  dryRun: boolean;
  audit: { seq: number; hash: string };
}

export interface FirewallOptions {
  policy: Policy;
  state?: FirewallState;
  audit?: AuditLog;
  lookupResolver?: LookupTableResolver;
  mintResolver?: MintResolver;
  clock?: () => number;
}

/** Lamports allowed for one ATA rent deposit (165-byte account) in simulation deltas. */
const ATA_RENT_ALLOWANCE = 2_100_000n;
const BASE_FEE_PER_SIGNATURE = 5_000n;
const DEFAULT_UNITS_PER_IX = 200_000n;
const MAX_UNITS = 1_400_000n;

interface Outflow {
  /** transfer: funds leave; ata_rent: agent pays rent for someone else's ATA; approve: delegate allowance. */
  kind: "transfer" | "ata_rent" | "approve";
  asset: string;
  amount: bigint;
  /** Recipient wallet when known; otherwise the raw destination account. */
  recipient: string;
  recipientResolved: boolean;
  instruction: number;
  /** For ata_rent: the mint of the ATA being created. */
  ataMint?: string;
  /** For ata_rent: true when every creation of this ATA in the tx used CreateIdempotent. */
  idempotent?: boolean;
}

interface Analysis {
  mints: Set<string>;
  reject: Reason[];
  hold: Reason[];
  outflows: Outflow[];
  spend: Map<string, bigint>;
  opaque: string[];
  solOverhead: bigint;
  decodedApprovals: Map<string, DecodedApproval>;
}

export class Firewall {
  readonly policy: Policy;
  readonly state: FirewallState;
  readonly audit: AuditLog;
  private readonly resolver: LookupTableResolver | undefined;
  private readonly mintResolver: MintResolver | undefined;
  private readonly clock: () => number;
  private readonly allowedPrograms: Set<string>;

  constructor(opts: FirewallOptions) {
    this.policy = opts.policy;
    this.state = opts.state ?? new FirewallState();
    this.audit = opts.audit ?? new AuditLog();
    this.resolver = opts.lookupResolver;
    this.mintResolver = opts.mintResolver;
    this.clock = opts.clock ?? Date.now;
    this.allowedPrograms = new Set([...CORE_PROGRAMS.keys(), ...opts.policy.extraPrograms.keys()]);
  }

  now(): number {
    return this.clock();
  }

  async evaluate(req: EvaluateRequest): Promise<Decision> {
    const now = this.clock();
    const dryRun = req.dryRun === true;
    try {
      // Keep the exact bytes evaluated even if the caller reuses its buffer during ALT resolution.
      const tx = typeof req.tx === "string" || req.tx.length > PACKET_DATA_SIZE ? req.tx : Uint8Array.from(req.tx);
      return await this.evaluateInner({ ...req, tx, ...(req.simulation !== undefined
        ? { simulation: structuredClone(req.simulation) } : {}) }, now, dryRun);
    } catch (err) {
      // Last line of defence: any unexpected error is a Reject.
      const detail = err instanceof Error ? err.message : String(err);
      return this.finish(now, dryRun, req.sessionId, "Reject", [{ code: "INTERNAL_ERROR", detail }], {});
    }
  }

  private async evaluateInner(req: EvaluateRequest, now: number, dryRun: boolean): Promise<Decision> {
    const p = this.policy;
    const sessionId = typeof req.sessionId === "string" && req.sessionId.length > 0 ? req.sessionId : undefined;
    if (!sessionId) {
      return this.finish(now, dryRun, "", "Reject", [{ code: "SESSION_REQUIRED", detail: "sessionId is required" }], {});
    }

    // 1. Decode. Malformed bytes never get further than this.
    let tx: DecodedTransaction;
    try {
      tx = typeof req.tx === "string" ? parseTransactionInput(req.tx) : decodeTransaction(req.tx);
    } catch (err) {
      const detail = err instanceof WireError ? err.message : `could not decode transaction: ${String(err)}`;
      return this.finish(now, dryRun, sessionId, "Reject", [{ code: "MALFORMED_TX", detail }], {});
    }
    const txHash = createHash("sha256").update(tx.message.bytes).digest("hex");
    const ctx = { txHash };

    // 2. Local pre-auth & DoS checks BEFORE any outbound RPC (ALT or Token-2022 mint reads).
    //    Revoked, replayed, throttled, or non-agent-signed transactions must never trigger RPC.
    const attemptKey = `${sessionId}:${req.idempotencyKey ?? txHash}`;
    if (!dryRun) {
      const attempts = this.state.noteAttempt(attemptKey, now, p.replayWindowMs);
      if (attempts > p.maxAttemptsPerWindow) {
        return this.finish(now, dryRun, sessionId, "Reject", [
          { code: "RETRY_STORM", detail: `${attempts} attempts in ${p.replayWindowMs} ms (limit ${p.maxAttemptsPerWindow})` },
        ], {}, ctx);
      }
    }
    if (this.state.isConsumed(txHash) || (req.idempotencyKey && this.state.isConsumed(`idem:${sessionId}:${req.idempotencyKey}`))) {
      return this.finish(now, dryRun, sessionId, "Reject", [
        { code: "REPLAY", detail: "this transaction or idempotency key was already approved or held" },
      ], {}, ctx);
    }
    const revokedPre = this.state.revokedReason(sessionId);
    if (revokedPre !== undefined) {
      return this.finish(now, dryRun, sessionId, "Reject", [{ code: "SESSION_REVOKED", detail: revokedPre }], {}, ctx);
    }
    // On Solana (legacy and v0), all required signers are static account keys [0..numRequiredSignatures).
    const staticSigners = tx.message.staticAccountKeys.slice(0, tx.message.header.numRequiredSignatures);
    if (!staticSigners.includes(p.agentWallet)) {
      return this.finish(now, dryRun, sessionId, "Reject", [
        { code: "AGENT_NOT_SIGNER", detail: "the policy's agentWallet is not a signer of this transaction" },
      ], {}, ctx);
    }

    // 3. Resolve lookup tables. An unresolved key could be the real recipient.
    let accounts: ResolvedAccount[];
    try {
      accounts = await resolveAccounts(tx.message, this.resolver);
    } catch (err) {
      const detail = err instanceof LookupError ? err.message : String(err);
      return this.finish(now, dryRun, sessionId, "Reject", [{ code: "ALT_UNRESOLVED", detail }], {}, ctx);
    }

    // 4. Analyze instructions and inspect any referenced Token-2022 mints.
    const claimed = (req.intent as { intent?: { recipient?: unknown } } | undefined)?.intent?.recipient;
    const a = this.analyze(tx, accounts, typeof claimed === "string" && isPubkey(claimed) ? [claimed] : []);
    for (const mint of a.mints) {
      if (a.reject.length) break;
      try {
        const account = await this.mintResolver?.(mint);
        if (!account) throw new Error("Missing mint");
        const risks = inspectToken2022Mint(account);
        if (risks.length) a.reject.push({ code: "TOKEN_2022_EXTENSION", detail: mint + ": " + risks.join(", ") });
      } catch {
        a.reject.push({ code: "TOKEN_2022_UNVERIFIED", detail: "Cannot verify mint " + mint });
      }
    }
    // ---- From here on everything is synchronous, so check-then-commit is atomic.
    now = this.clock();

    // 5. Re-verify replay and revocation atomically after async RPC resolution to prevent TOCTOU races.
    if (this.state.isConsumed(txHash) || (req.idempotencyKey && this.state.isConsumed(`idem:${sessionId}:${req.idempotencyKey}`))) {
      return this.finish(now, dryRun, sessionId, "Reject", [
        { code: "REPLAY", detail: "this transaction or idempotency key was already approved or held" },
      ], {}, ctx);
    }
    const revoked = this.state.revokedReason(sessionId);
    if (revoked !== undefined) {
      return this.finish(now, dryRun, sessionId, "Reject", [{ code: "SESSION_REVOKED", detail: revoked }], {}, ctx);
    }

    // 7. Simulation evidence, when supplied, can only make the verdict stricter.
    //    Opaque programs need BOTH simulation evidence and a human: simulation shows
    //    balance deltas, not state changes (a delegate set inside a protocol, a new
    //    withdraw authority), so a zero-delta simulation never clears one on its own.
    if (a.opaque.length > 0 && req.simulation === undefined) {
      a.reject.push({
        code: "OPAQUE_REQUIRES_SIMULATION",
        detail: `opaque program(s) ${a.opaque.join(", ")} require simulation evidence before a human can review them`,
      });
    } else if (req.simulation !== undefined && a.reject.length === 0) {
      const finding = checkSimulation({
        evidence: req.simulation,
        tx: req.tx, now,
        agent: p.agentWallet,
        allowedPrograms: this.allowedPrograms,
        cappedAssets: new Set(p.caps.keys()),
        decoded: a.spend,
        solOverhead: a.solOverhead,
        trustObserved: a.opaque.length > 0,
        decodedApprovals: a.decodedApprovals,
      });
      if (!finding.ok) {
        a.reject.push({ code: finding.code, detail: finding.detail });
      } else {
        for (const [asset, amount] of finding.observed) {
          if (amount > (a.spend.get(asset) ?? 0n)) a.spend.set(asset, amount);
        }
        if (a.opaque.length > 0) {
          // Simulation tells us how much leaves, not where it goes or what state changed.
          a.hold.push({
            code: "HOLD_OPAQUE_PROGRAM",
            detail: `opaque program(s) ${a.opaque.join(", ")} always need a human, even when simulation shows no balance change`,
          });
        }
      }
    }

    // 8. Intent binding.
    let intent: SolIntent | undefined;
    let iHash: string | undefined;
    let intentSigner: string | undefined;
    if (req.intent !== undefined || p.requireIntent) {
      if (req.intent === undefined) {
        a.reject.push({ code: "INTENT_REQUIRED", detail: "policy requires a signed OPENGUARD_SOL_INTENT_v1" });
      } else {
        try {
          intentSigner = (req.intent as { signer?: string } | null)?.signer;
          intent = verifySignedIntent(req.intent, {
            trustedSigners: p.intentSigners,
            cluster: p.cluster,
            agent: p.agentWallet,
            sessionId,
            now,
            maxTtlMs: p.maxIntentTtlMs,
            lastNonce: typeof intentSigner === "string" ? this.state.lastNonce(intentSigner) : undefined,
          });
          iHash = intentHash(intent);
          a.reject.push(...this.checkBinding(intent, a));
        } catch (err) {
          if (err instanceof IntentError) a.reject.push({ code: err.code, detail: err.message });
          else throw err;
        }
      }
    }

    // 9. Recipient allowlist (a valid signed intent already authorises its recipient).
    if (p.recipientAllowlist && !intent) {
      for (const o of a.outflows) {
        // Delegates are gated by policy.approvalDelegates, a dedicated allowlist.
        if (o.kind === "approve") continue;
        if (o.recipientResolved && p.recipientAllowlist.has(o.recipient)) continue;
        const reason = {
          code: "UNKNOWN_RECIPIENT",
          detail: `recipient ${o.recipient} is not on the allowlist`,
          instruction: o.instruction,
        };
        if (p.unknownRecipient === "reject") a.reject.push(reason);
        else a.hold.push({ ...reason, code: "HOLD_RECIPIENT" });
      }
    }

    // 10. Spend caps (BigInt, rolling windows, pending holds included).
    for (const [asset, amount] of a.spend) {
      const caps = p.caps.get(asset);
      if (!caps) {
        a.reject.push({ code: "UNCAPPED_ASSET", detail: `no spend cap configured for ${asset}` });
        continue;
      }
      const used = this.state.usage(asset, now);
      const pending = this.state.pendingHoldSpend(asset, now);
      if (amount > caps.perTx) {
        a.reject.push({ code: "CAP_PER_TX", detail: `${asset} ${amount} exceeds per-tx cap ${caps.perTx}` });
      } else if (used.hourly + pending + amount > caps.hourly) {
        a.reject.push({ code: "CAP_HOURLY", detail: `${asset} rolling 1h spend would reach ${used.hourly + pending + amount} (cap ${caps.hourly})` });
      } else if (used.daily + pending + amount > caps.daily) {
        a.reject.push({ code: "CAP_DAILY", detail: `${asset} rolling 24h spend would reach ${used.daily + pending + amount} (cap ${caps.daily})` });
      } else if (amount > caps.holdAbove) {
        a.hold.push({ code: "HOLD_AMOUNT", detail: `${asset} ${amount} is above the auto-approve threshold ${caps.holdAbove}` });
      }
    }

    const spend = Object.fromEntries([...a.spend].map(([k, v]) => [k, v.toString()]));
    const extra = { txHash, intentHash: iHash };

    if (a.reject.length > 0) return this.finish(now, dryRun, sessionId, "Reject", a.reject, spend, extra);

    const commonCommit = () => {
      this.state.consume(txHash, now);
      if (req.idempotencyKey) this.state.consume(`idem:${sessionId}:${req.idempotencyKey}`, now);
      if (intent && intentSigner) this.state.useNonce(intentSigner, BigInt(intent.nonce));
    };

    if (a.hold.length > 0) {
      let holdId: string | undefined;
      if (!dryRun) {
        holdId = randomUUID();
        const item: HoldItem = {
          id: holdId,
          createdAt: now,
          expiresAt: Math.min(now + p.holdTtlMs, intent?.expiresAt ?? Infinity,
            req.simulation ? req.simulation.simulatedAtMs + SIMULATION_TTL_MS : Infinity),
          sessionId,
          txHash,
          txBase64: Buffer.from(typeof req.tx === "string" ? Buffer.from(req.tx.trim(), "base64") : req.tx).toString("base64"),
          reasons: a.hold.map((r) => `${r.code}: ${r.detail}`),
          spend: { ...spend },
          status: "pending",
        };
        if (intent && intentSigner) {
          item.intentSigner = intentSigner;
          item.intentNonce = intent.nonce;
          item.intentExpiresAt = intent.expiresAt;
        }
        commonCommit();
        this.state.addHold(item);
      }
      return this.finish(now, dryRun, sessionId, "HoldForHuman", a.hold, spend, { ...extra, holdId });
    }

    if (!dryRun) {
      commonCommit();
      this.state.recordSpend(this.spendEntries(a.spend, sessionId, txHash, now));
    }
    return this.finish(now, dryRun, sessionId, "AutoApprove", [], spend, extra);
  }

  // ---------------------------------------------------------------- analysis

  private analyze(tx: DecodedTransaction, accounts: ResolvedAccount[], knownWallets: string[]): Analysis {
    const p = this.policy;
    const agent = p.agentWallet;
    const out: Analysis = {
      mints: new Set(),
      reject: [],
      hold: [],
      outflows: [],
      spend: new Map(),
      opaque: [],
      solOverhead: 0n,
      decodedApprovals: new Map(),
    };
    const add = (asset: string, amount: bigint) => out.spend.set(asset, (out.spend.get(asset) ?? 0n) + amount);

    // Pass 1: decode everything.
    const actions: Action[] = [];
    const ataOwners = new Map<string, string>();
    for (const [i, cix] of tx.message.instructions.entries()) {
      const programId = accounts[cix.programIdIndex]!.address;
      const view = { programId, accounts: cix.accountIndexes.map((k) => accounts[k]!), data: cix.data };
      let action = decodeInstruction(view);
      if (action === undefined) {
        if (p.extraPrograms.has(programId)) {
          action = { kind: "opaque", program: programId };
        } else {
          out.reject.push({ code: "UNKNOWN_PROGRAM", detail: `program ${programId} is not on the allowlist`, instruction: i });
          action = { kind: "blocked", program: programId, code: "MALFORMED_INSTRUCTION", detail: "unknown program" };
        }
      }
      if (
        action.kind === "ata_create" &&
        associatedTokenAddress(action.owner, action.mint, action.tokenProgram) === action.ata
      ) {
        ataOwners.set(`${action.ata}:${action.mint}:${action.tokenProgram}`, action.owner);
      }
      actions.push(action);
    }

    // Owner of a destination token account, if we can prove it.
    const capped = [...p.caps.keys()].filter((k) => k !== SOL);
    const candidates = (): string[] => [
      ...knownWallets,
      ...(p.recipientAllowlist ?? []),
      ...ataOwners.values(),
      agent,
    ];
    const ownerOf = (tokenAccount: string, mint: string, program: string): string | undefined => {
      const viaCreate = ataOwners.get(`${tokenAccount}:${mint}:${program}`);
      if (viaCreate !== undefined) return viaCreate;
      return candidates().find((w) => associatedTokenAddress(w, mint, program) === tokenAccount);
    };
    const mintOfAgentAccount = (tokenAccount: string, program: string): string | undefined =>
      capped.find((m) => associatedTokenAddress(agent, m, program) === tokenAccount);

    // Pass 2: interpret.
    let cuLimit: bigint | undefined;
    let cuPrice: bigint | undefined;
    let heapFrameSeen = false;
    let nonBudget = 0n;
    // Track agent-owned and non-agent ATA creations deduplicated by ATA address:
    // repeated CreateIdempotent calls on the same ATA can pay rent at most once (and 0 if already initialized).
    const agentOwnAtas = new Map<string, boolean>();
    const nonAgentAtas = new Map<string, { owner: string; mint: string; instruction: number; allIdempotent: boolean }>();
    for (const [i, act] of actions.entries()) {
      const reject = (code: string, detail: string) => out.reject.push({ code, detail, instruction: i });
      switch (act.kind) {
        case "blocked":
          if (act.detail !== "unknown program") reject(act.code, act.detail);
          nonBudget++;
          break;
        case "opaque":
          out.opaque.push(p.extraPrograms.get(act.program) ?? act.program);
          nonBudget++;
          break;
        case "sol_transfer":
          nonBudget++;
          if (act.from !== agent) {
            reject("FOREIGN_SOURCE", `SOL transfer source ${act.from} is not the agent wallet`);
            break;
          }
          add(SOL, act.lamports);
          out.outflows.push({ kind: "transfer", asset: SOL, amount: act.lamports, recipient: act.to, recipientResolved: true, instruction: i });
          break;
        case "create_account":
          nonBudget++;
          if (act.from !== agent) {
            reject("FOREIGN_SOURCE", `CreateAccount funder ${act.from} is not the agent wallet`);
            break;
          }
          if (act.newAccount === agent) {
            reject("ASSIGN_OWNER", "CreateAccount cannot target the agent wallet");
            break;
          }
          if (!this.allowedPrograms.has(act.owner)) {
            reject("ASSIGN_OWNER", `CreateAccount owner program ${act.owner} is not on the allowlist`);
            break;
          }
          add(SOL, act.lamports);
          out.outflows.push({ kind: "transfer", asset: SOL, amount: act.lamports, recipient: act.newAccount, recipientResolved: true, instruction: i });
          break;
        case "spl_transfer": {
          nonBudget++;
          if (act.authority !== agent) {
            reject("FOREIGN_SOURCE", `token transfer authority ${act.authority} is not the agent wallet`);
            break;
          }
          const mint = act.mint ?? mintOfAgentAccount(act.source, act.program);
          if (mint === undefined) {
            reject("UNRESOLVED_MINT", "plain Transfer from a token account that is not an agent ATA for a capped mint");
            break;
          }
          if (associatedTokenAddress(agent, mint, act.program) !== act.source) {
            reject("FOREIGN_SOURCE", `token source ${act.source} is not the agent's associated token account`);
            break;
          }
          if (act.program === TOKEN_2022_PROGRAM) out.mints.add(mint);
          add(mint, act.amount);
          const owner = ownerOf(act.destination, mint, act.program);
          out.outflows.push({
            kind: "transfer",
            asset: mint,
            amount: act.amount,
            recipient: owner ?? act.destination,
            recipientResolved: owner !== undefined,
            instruction: i,
          });
          break;
        }
        case "spl_approve": {
          nonBudget++;
          if (act.amount === U64_MAX) {
            reject("UNLIMITED_APPROVE", `unlimited delegate approval to ${act.delegate}`);
            break;
          }
          if (act.owner !== agent) {
            reject("FOREIGN_SOURCE", `approval owner ${act.owner} is not the agent wallet`);
            break;
          }
          if (!p.approvalDelegates.has(act.delegate)) {
            reject("APPROVE", `delegate ${act.delegate} is not in policy.approvalDelegates`);
            break;
          }
          const mint = act.mint ?? mintOfAgentAccount(act.source, act.program);
          const caps = mint === undefined ? undefined : p.caps.get(mint);
          if (!caps) {
            reject("UNRESOLVED_MINT", "approval for an unknown or uncapped mint");
            break;
          }
          if (associatedTokenAddress(agent, mint!, act.program) !== act.source) {
            reject("FOREIGN_SOURCE", `approval source ${act.source} is not the agent's associated token account`);
            break;
          }
          if (act.amount > caps.perTx) {
            reject("APPROVE", `approval of ${act.amount} exceeds per-tx cap ${caps.perTx}`);
            break;
          }
          // An allowance is spend the delegate can take at any time: count it in full,
          // so several approvals sum toward perTx/hourly/daily, reserve headroom while
          // held, are recorded on human approval, and are visible to intent binding.
          if (act.program === TOKEN_2022_PROGRAM) out.mints.add(mint!);
          // Bind simulation delegate verification to this exact (sourceTokenAccount, delegate, amount).
          out.decodedApprovals.set(act.source, { delegate: act.delegate, amount: act.amount });
          add(mint!, act.amount);
          out.outflows.push({ kind: "approve", asset: mint!, amount: act.amount, recipient: act.delegate, recipientResolved: true, instruction: i });
          out.hold.push({ code: "HOLD_APPROVE", detail: `delegate ${act.delegate} for ${act.amount} needs a human`, instruction: i });
          break;
        }
        case "ata_create":
          if (act.tokenProgram === TOKEN_2022_PROGRAM) out.mints.add(act.mint);
          nonBudget++;
          if (associatedTokenAddress(act.owner, act.mint, act.tokenProgram) !== act.ata) {
            reject("MALFORMED_INSTRUCTION", "ATA create address does not match owner/mint derivation");
            break;
          }
          if (act.payer !== agent) break;
          if (act.owner === agent) {
            // The agent's own ATA: rent stays with the agent and can be reclaimed by it.
            // Deduplicate by ATA address so repeated CreateIdempotent calls cannot inflate solOverhead.
            const prevIdempotent = agentOwnAtas.get(act.ata);
            agentOwnAtas.set(act.ata, prevIdempotent === undefined ? act.idempotent : prevIdempotent && act.idempotent);
            break;
          }
          // Rent for someone else's ATA is SOL that leaves: deduplicate by ATA address so repeated
          // CreateIdempotent calls cannot multiply decoded SOL spend or intent rentCovered allowance.
          {
            const prev = nonAgentAtas.get(act.ata);
            if (prev === undefined) {
              nonAgentAtas.set(act.ata, { owner: act.owner, mint: act.mint, instruction: i, allIdempotent: act.idempotent });
            } else {
              prev.allIdempotent = prev.allIdempotent && act.idempotent;
            }
          }
          break;
        case "spl_revoke":
          nonBudget++;
          if (act.owner !== agent) {
            reject("FOREIGN_SOURCE", `revoke owner ${act.owner} is not the agent wallet`);
          } else {
            out.decodedApprovals.delete(act.source);
          }
          break;
        case "spl_sync_native":
        case "memo":
          nonBudget++;
          break;
        case "compute_unit_limit":
          if (cuLimit !== undefined) reject("DUPLICATE_COMPUTE_BUDGET", "SetComputeUnitLimit appears twice");
          cuLimit = BigInt(act.units);
          break;
        case "compute_unit_price":
          if (cuPrice !== undefined) reject("DUPLICATE_COMPUTE_BUDGET", "SetComputeUnitPrice appears twice");
          cuPrice = act.microLamports;
          break;
        case "heap_frame":
          if (heapFrameSeen) reject("DUPLICATE_COMPUTE_BUDGET", "RequestHeapFrame appears twice");
          if (act.bytes < 32_768 || act.bytes > 262_144 || act.bytes % 1024 !== 0) {
            reject("COMPUTE_BUDGET_NOT_ALLOWED", `RequestHeapFrame bytes ${act.bytes} out of valid range`);
          }
          heapFrameSeen = true;
          break;
      }
    }

    // Grant rent allowance for each unique agent-owned ATA, EXCEPT idempotent creations paired
    // with an opaque program (a no-op CreateIdempotent on an existing ATA would otherwise hide
    // up to 2.1M lamports of real SOL outflow from the opaque program in simulation).
    for (const allIdempotent of agentOwnAtas.values()) {
      if (out.opaque.length === 0 || !allIdempotent) {
        out.solOverhead += ATA_RENT_ALLOWANCE;
      }
    }

    // Record deduplicated non-agent ATA rent outflows. Under opaque programs, do not inflate
    // decoded SOL spend for idempotent creations (simulation's observed SOL outflow governs instead).
    for (const entry of nonAgentAtas.values()) {
      if (out.opaque.length === 0 || !entry.allIdempotent) {
        add(SOL, ATA_RENT_ALLOWANCE);
      }
      out.outflows.push({
        kind: "ata_rent",
        asset: SOL,
        amount: ATA_RENT_ALLOWANCE,
        recipient: entry.owner,
        recipientResolved: true,
        instruction: entry.instruction,
        ataMint: entry.mint,
        idempotent: entry.allIdempotent,
      });
    }

    const requested = cuLimit ?? nonBudget * DEFAULT_UNITS_PER_IX;
    const units = requested < MAX_UNITS ? requested : MAX_UNITS;
    const priorityFee = ((cuPrice ?? 0n) * units + 999_999n) / 1_000_000n;
    if (priorityFee > p.maxPriorityFeeLamports) {
      out.reject.push({
        code: "PRIORITY_FEE_TOO_HIGH",
        detail: `priority fee ${priorityFee} lamports exceeds ${p.maxPriorityFeeLamports}`,
      });
    }
    // Only credit transaction fees to agent's solOverhead when the agent is actually the fee payer (account 0).
    if (accounts[0]?.address === agent) {
      out.solOverhead += priorityFee + BASE_FEE_PER_SIGNATURE * BigInt(tx.message.header.numRequiredSignatures);
    }
    return out;
  }

  private checkBinding(intent: SolIntent, a: Analysis): Reason[] {
    const reasons: Reason[] = [];
    let total = 0n;
    // Paying rent for the intent recipient's ATA of the intent asset is part of
    // delivering that intent. It still counts against SOL caps (step 10).
    const rentCovered = new Map<string, bigint>();
    const flagged = new Set<string>();
    for (const o of a.outflows) {
      if (o.kind === "ata_rent" && o.asset !== intent.asset && o.recipient === intent.recipient && o.ataMint === intent.asset) {
        // Under an opaque program, a CreateIdempotent ATA on an existing account costs 0 lamports
        // and must NOT grant a rent credit that hides opaque SOL theft from intent binding.
        if (a.opaque.length === 0 || !o.idempotent) {
          rentCovered.set(o.asset, (rentCovered.get(o.asset) ?? 0n) + o.amount);
        }
        continue;
      }
      if (o.asset !== intent.asset) {
        flagged.add(o.asset);
        reasons.push({ code: "INTENT_BINDING", detail: `outflow of ${o.asset} is not covered by the intent (asset ${intent.asset})`, instruction: o.instruction });
        continue;
      }
      if (!o.recipientResolved || o.recipient !== intent.recipient) {
        reasons.push({ code: "INTENT_BINDING", detail: `destination ${o.recipient} is not the intent recipient`, instruction: o.instruction });
      }
      total += o.amount;
    }
    for (const [asset, amount] of a.spend) {
      if (asset !== intent.asset && amount > (rentCovered.get(asset) ?? 0n) && !flagged.has(asset)) {
        reasons.push({ code: "INTENT_BINDING", detail: `observed outflow of ${asset} is not covered by the intent` });
      }
    }
    const spent = a.spend.get(intent.asset) ?? 0n;
    if (spent > total) {
      // Simulation saw more leave than the decoded transfers explain: destination unknown.
      reasons.push({ code: "INTENT_BINDING", detail: `${spent - total} of ${intent.asset} leaves through an undecoded path` });
    }
    const limit = BigInt(intent.maxAmount);
    if (spent > limit) {
      reasons.push({ code: "INTENT_BINDING", detail: `outflow ${spent} exceeds intent maxAmount ${limit}` });
    }
    return reasons;
  }

  private spendEntries(spend: Map<string, bigint>, sessionId: string, txHash: string, ts: number): SpendEntry[] {
    return [...spend].filter(([, v]) => v > 0n).map(([asset, amount]) => ({ ts, sessionId, asset, amount, txHash }));
  }

  private finish(
    now: number,
    dryRun: boolean,
    sessionId: string,
    verdict: Verdict,
    reasons: Reason[],
    spend: Record<string, string>,
    extra: { txHash?: string; intentHash?: string | undefined; holdId?: string | undefined } = {},
  ): Decision {
    const entry: AuditEntry = this.audit.append(
      {
        type: dryRun ? "evaluate.dry_run" : "evaluate",
        sessionId,
        verdict,
        reasons: reasons.map((r) => r.code),
        txHash: extra.txHash ?? null,
        intentHash: extra.intentHash ?? null,
        holdId: extra.holdId ?? null,
        spend,
      },
      now,
    );
    if (!dryRun) {
      this.state.prune(now);
      this.state.persist();
    }
    return {
      verdict,
      reasons,
      txHash: extra.txHash,
      spend,
      holdId: extra.holdId,
      intentHash: extra.intentHash,
      dryRun,
      audit: { seq: entry.seq, hash: entry.hash },
    };
  }

  // ---------------------------------------------------------------- human decisions

  /**
   * A human approves a held transaction. Caps are checked again because time
   * has passed and other spends may have landed. This method is deliberately
   * NOT exposed through the MCP server: an agent must not approve its own holds.
   */
  approveHold(id: string, approver: string, now: number = this.clock()): Decision {
    const hold = this.state.listHolds(now).find((h) => h.id === id);
    const reject = (code: string, detail: string) =>
      this.finishHuman(now, "Reject", [{ code, detail }], hold, approver);
    if (!hold) return reject("HOLD_NOT_FOUND", `no hold with id ${id}`);
    if (hold.status !== "pending") return reject("HOLD_NOT_PENDING", `hold is ${hold.status}`);
    if (this.state.revokedReason(hold.sessionId) !== undefined) {
      return reject("SESSION_REVOKED", "session was revoked while the hold was pending");
    }

    const spend = new Map(Object.entries(hold.spend).map(([k, v]) => [k, BigInt(v)]));
    for (const [asset, amount] of spend) {
      const caps = this.policy.caps.get(asset);
      if (!caps) return reject("UNCAPPED_ASSET", `no cap for ${asset}`);
      // The policy may have been tightened while the hold was pending.
      if (amount > caps.perTx) return reject("CAP_PER_TX", `${asset} ${amount} exceeds per-tx cap ${caps.perTx}`);
      const used = this.state.usage(asset, now);
      const otherPending = this.state.pendingHoldSpend(asset, now) - amount;
      if (used.hourly + otherPending + amount > caps.hourly) return reject("CAP_HOURLY", `${asset} hourly cap reached`);
      if (used.daily + otherPending + amount > caps.daily) return reject("CAP_DAILY", `${asset} daily cap reached`);
    }
    hold.status = "approved";
    hold.decidedAt = now;
    hold.decidedBy = approver;
    this.state.recordSpend(this.spendEntries(spend, hold.sessionId, hold.txHash, now));
    return this.finishHuman(now, "AutoApprove", [{ code: "HUMAN_APPROVED", detail: `approved by ${approver}` }], hold, approver);
  }

  rejectHold(id: string, approver: string, now: number = this.clock()): Decision {
    const hold = this.state.listHolds(now).find((h) => h.id === id);
    if (!hold) return this.finishHuman(now, "Reject", [{ code: "HOLD_NOT_FOUND", detail: id }], hold, approver);
    if (hold.status !== "pending") {
      return this.finishHuman(now, "Reject", [{ code: "HOLD_NOT_PENDING", detail: `hold is ${hold.status}` }], hold, approver);
    }
    hold.status = "rejected";
    hold.decidedAt = now;
    hold.decidedBy = approver;
    return this.finishHuman(now, "Reject", [{ code: "HUMAN_REJECTED", detail: `rejected by ${approver}` }], hold, approver);
  }

  revokeSession(sessionId: string, reason: string, now: number = this.clock()): AuditEntry {
    this.state.revoke(sessionId, reason);
    for (const h of this.state.listHolds(now)) {
      if (h.sessionId === sessionId && h.status === "pending") {
        h.status = "rejected";
        h.decidedAt = now;
        h.decidedBy = "session-revoked";
      }
    }
    this.state.persist();
    return this.audit.append({ type: "session.revoke", sessionId, reason }, now);
  }

  private finishHuman(now: number, verdict: Verdict, reasons: Reason[], hold: HoldItem | undefined, approver: string): Decision {
    const entry = this.audit.append(
      {
        type: "hold.decision",
        holdId: hold?.id ?? null,
        sessionId: hold?.sessionId ?? null,
        verdict,
        reasons: reasons.map((r) => r.code),
        approver,
        txHash: hold?.txHash ?? null,
      },
      now,
    );
    this.state.persist();
    return {
      verdict,
      reasons,
      txHash: hold?.txHash,
      spend: { ...hold?.spend },
      holdId: hold?.id,
      intentHash: undefined,
      dryRun: false,
      audit: { seq: entry.seq, hash: entry.hash },
    };
  }

  /** Remaining headroom per asset, for quotes. */
  remaining(now: number = this.clock()): Record<string, { perTx: string; hourly: string; daily: string }> {
    const out: Record<string, { perTx: string; hourly: string; daily: string }> = {};
    for (const [asset, caps] of this.policy.caps) {
      const used = this.state.usage(asset, now);
      const pending = this.state.pendingHoldSpend(asset, now);
      const left = (cap: bigint, u: bigint) => (cap > u + pending ? cap - u - pending : 0n).toString();
      out[asset] = { perTx: caps.perTx.toString(), hourly: left(caps.hourly, used.hourly), daily: left(caps.daily, used.daily) };
    }
    return out;
  }
}
