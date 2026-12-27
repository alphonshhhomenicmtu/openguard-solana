// Red-team adversarial regression suite for OpenGuard-Solana M1.
// Covers solOverhead bypasses, CPI authority/delegate/close hijacks,
// Token-2022 & SPL decoder traps, PDA isOnCurve & Ed25519 torsion parity,
// ALT/wire edge cases, policy/audit/state hardening, and MCP/CLI injection defense.

import { describe, expect, it } from "vitest";
import { PassThrough } from "node:stream";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  ComputeBudgetProgram,
  PublicKey,
  SystemProgram,
} from "@solana/web3.js";
import {
  TOKEN_2022_PROGRAM_ID,
  TOKEN_PROGRAM_ID,
  createApproveCheckedInstruction,
  createApproveInstruction,
  createAssociatedTokenAccountIdempotentInstruction,
  createTransferCheckedInstruction,
  createRevokeInstruction,
  createSyncNativeInstruction,
  getAssociatedTokenAddressSync,
} from "@solana/spl-token";
import {
  AuditLog,
  Firewall,
  FirewallState,
  OpenGuardMcpServer,
  PolicyError,
  RpcLookupResolver,
  SolanaRpc,
  StaticLookupResolver,
  checkSimulation,
  collectSimulationEvidence,
  createProgramAddress,
  decodeMessage,
  decodePubkey,
  decodeTransaction,
  encodeBase58,
  guardGrokToolCalls,
  inspectToken2022Mint,
  isOnCurve,
  parseGrokToolPolicy,
  parseLookupTableAccount,
  parsePolicy,
  resolveAccounts,
  transactionDigest,
  verifyChain,
  verifyEd25519,
  verifySignedIntent,
  WireError,
  type FetchLike,
  type SimulationEvidence,
} from "../src/index.js";
import { main } from "../src/cli/main.js";
import {
  AGENT,
  ALICE,
  ALT_ADDR,
  BASE_POLICY,
  DELEGATE,
  EVIL_PROGRAM,
  MALLORY,
  ROUTER,
  T0,
  USDC,
  USDG,
  firewall,
  intentSigner,
  key,
  legacyTx,
  lut,
  makeIntent,
  manualClock,
  opaque,
  policy,
  signIntent,
  v0Tx,
} from "./helpers.js";

const ata = (owner: PublicKey, mint = USDC, program = TOKEN_PROGRAM_ID) =>
  getAssociatedTokenAddressSync(mint, owner, false, program);
const codes = (d: { reasons: { code: string }[] }) => d.reasons.map((r) => r.code);

function tokenAccountData(opts: {
  mint: PublicKey;
  owner: PublicKey;
  amount: bigint;
  delegate?: PublicKey;
  delegatedAmount?: bigint;
  closeAuthority?: PublicKey;
}): string {
  const b = Buffer.alloc(165);
  b.set(decodePubkey(opts.mint.toBase58()), 0);
  b.set(decodePubkey(opts.owner.toBase58()), 32);
  b.writeBigUInt64LE(opts.amount, 64);
  if (opts.delegate) {
    b.writeUInt32LE(1, 72);
    b.set(decodePubkey(opts.delegate.toBase58()), 76);
  }
  b[108] = 1; // Initialized
  if (opts.delegatedAmount !== undefined) {
    b.writeBigUInt64LE(opts.delegatedAmount, 121);
  }
  if (opts.closeAuthority) {
    b.writeUInt32LE(1, 129);
    b.set(decodePubkey(opts.closeAuthority.toBase58()), 133);
  }
  return b.toString("base64");
}

describe("red-team: solOverhead inflation & fee-payer bypasses", () => {
  it("does not credit transaction fees to agent solOverhead when another key is fee payer", async () => {
    // Mallory is account 0 (fee payer); Agent is co-signer paying 0 transaction fees.
    const tx = legacyTx(
      [
        ComputeBudgetProgram.setComputeUnitLimit({ units: 1_000_000 }),
        ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 100_000 }), // 100,000 lamport priority fee paid by Mallory
        SystemProgram.transfer({ fromPubkey: AGENT, toPubkey: ALICE, lamports: 1_000 }),
      ],
      MALLORY,
    );
    // Simulation shows Agent lost 1,000 + 80,000 hidden lamports (previously masked by Mallory's 100,000 priority fee!).
    const sim: SimulationEvidence = {
      transactionDigest: transactionDigest(tx),
      simulatedAtMs: T0,
      err: null,
      lamports: { pre: "5000000000", post: String(5_000_000_000 - 81_000) },
      tokenBalances: [],
      invokedPrograms: [],
    };
    const d = await firewall().evaluate({ tx, sessionId: "s", simulation: sim });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toEqual(["SIM_HIDDEN_OUTFLOW"]);
  });

  it("deduplicates repeated agent-own CreateIdempotent ATAs so solOverhead cannot be multiplied", async () => {
    const createSelf = createAssociatedTokenAccountIdempotentInstruction(AGENT, ata(AGENT), AGENT, USDC);
    const tx = legacyTx([createSelf, createSelf, createSelf, createSelf, createSelf]);
    // Attacker tries to hide 5,000,000 lamports behind 5x repeated CreateIdempotent (previously 5 * 2.1M = 10.5M overhead!).
    const sim: SimulationEvidence = {
      transactionDigest: transactionDigest(tx),
      simulatedAtMs: T0,
      err: null,
      lamports: { pre: "5000000000", post: String(5_000_000_000 - 5_000_000) },
      tokenBalances: [],
      invokedPrograms: [],
    };
    const d = await firewall().evaluate({ tx, sessionId: "s", simulation: sim });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toEqual(["SIM_HIDDEN_OUTFLOW"]);
  });

  it("does not grant CreateIdempotent rent overhead when an opaque program is present", async () => {
    const createSelf = createAssociatedTokenAccountIdempotentInstruction(AGENT, ata(AGENT), AGENT, USDC);
    const tx = v0Tx([createSelf, opaque(ROUTER, [AGENT, ata(AGENT)])]);
    // Opaque program steals 2,000,000 lamports while CreateIdempotent on an existing ATA costs 0 lamports.
    const sim: SimulationEvidence = {
      transactionDigest: transactionDigest(tx),
      simulatedAtMs: T0,
      err: null,
      lamports: { pre: "5000000000", post: String(5_000_000_000 - 5_000 - 2_000_000) },
      tokenBalances: [],
      invokedPrograms: [],
    };
    const d = await firewall().evaluate({ tx, sessionId: "s", simulation: sim });
    expect(d.verdict).toBe("HoldForHuman");
    // The 2,000,000 lamport outflow MUST be counted as SOL spend, not erased as ATA rent overhead!
    expect(d.spend.SOL).toBe("2000000");
  });
});

describe("red-team: SPL Token / Token-2022 / System / ComputeBudget decoder traps", () => {
  it("rejects ApproveChecked on a non-ATA token account owned by agent", async () => {
    const nonAta = key(91);
    const ix = createApproveCheckedInstruction(nonAta, USDC, DELEGATE, AGENT, 1_000n, 6);
    const d = await firewall().evaluate({ tx: legacyTx([ix]), sessionId: "s" });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toContain("FOREIGN_SOURCE");
  });

  it("rejects Approve, ApproveChecked, Revoke, and SyncNative carrying extra multisig accounts", async () => {
    const extra = { pubkey: MALLORY, isSigner: false, isWritable: false };
    const ixs = [
      createApproveInstruction(ata(AGENT), DELEGATE, AGENT, 10n),
      createApproveCheckedInstruction(ata(AGENT), USDC, DELEGATE, AGENT, 10n, 6),
      createRevokeInstruction(ata(AGENT), AGENT),
      createSyncNativeInstruction(ata(AGENT)),
    ];
    for (const ix of ixs) {
      ix.keys.push(extra);
      const d = await firewall().evaluate({ tx: legacyTx([ix]), sessionId: "s" });
      expect(d.verdict).toBe("Reject");
    }
  });

  it("rejects Revoke where owner is not the agent wallet", async () => {
    const ix = createRevokeInstruction(ata(MALLORY), MALLORY);
    const tx = legacyTx([ix, SystemProgram.transfer({ fromPubkey: AGENT, toPubkey: ALICE, lamports: 1 })]);
    const d = await firewall().evaluate({ tx, sessionId: "s" });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toContain("FOREIGN_SOURCE");
  });

  it("rejects System CreateAccount assigning ownership to an unlisted program or targeting agent", async () => {
    const badOwner = SystemProgram.createAccount({
      fromPubkey: AGENT,
      newAccountPubkey: key(92),
      lamports: 1_000,
      space: 0,
      programId: EVIL_PROGRAM,
    });
    const d1 = await firewall().evaluate({ tx: legacyTx([badOwner]), sessionId: "s" });
    expect(d1.verdict).toBe("Reject");
    expect(codes(d1)).toContain("ASSIGN_OWNER");

    const selfTarget = SystemProgram.createAccount({
      fromPubkey: AGENT,
      newAccountPubkey: AGENT,
      lamports: 0,
      space: 0,
      programId: TOKEN_PROGRAM_ID,
    });
    const d2 = await firewall().evaluate({ tx: legacyTx([selfTarget]), sessionId: "s" });
    expect(d2.verdict).toBe("Reject");
    expect(codes(d2)).toContain("ASSIGN_OWNER");
  });

  it("rejects duplicate or out-of-range RequestHeapFrame compute budget instructions", async () => {
    const validHeap = ComputeBudgetProgram.requestHeapFrame({ bytes: 65_536 });
    const dup = await firewall().evaluate({ tx: legacyTx([validHeap, validHeap]), sessionId: "s" });
    expect(codes(dup)).toContain("DUPLICATE_COMPUTE_BUDGET");

    const badHeap = ComputeBudgetProgram.requestHeapFrame({ bytes: 1024 * 512 });
    const oob = await firewall().evaluate({ tx: legacyTx([badHeap]), sessionId: "s" });
    expect(codes(oob)).toContain("COMPUTE_BUDGET_NOT_ALLOWED");
  });

  it("rejects non-Uint8Array data in inspectToken2022Mint", () => {
    expect(() => inspectToken2022Mint({ owner: TOKEN_2022_PROGRAM_ID.toBase58(), data: "not-bytes" as unknown as Uint8Array })).toThrow();
  });
});

describe("red-team: CPI authority hijacks & simulation hardening", () => {
  const routerTx = v0Tx([opaque(ROUTER, [AGENT, ata(AGENT)])]);

  async function runRpcSim(preToken: string, postToken: string | null, postAgentOwner = "11111111111111111111111111111111") {
    const decoded = decodeTransaction(routerTx);
    const accounts = await resolveAccounts(decoded.message, undefined);
    const fetchImpl: FetchLike = async (_url, init) => {
      const body = JSON.parse(init.body) as { method: string; id: number; params: [unknown, { accounts?: { addresses: string[] } }] };
      const acct = (addr: string, pre: boolean) => {
        if (addr === AGENT.toBase58()) {
          return {
            lamports: 5_000_000_000,
            owner: pre ? "11111111111111111111111111111111" : postAgentOwner,
            data: ["", "base64"],
          };
        }
        if (addr === ata(AGENT).toBase58()) {
          if (!pre && postToken === null) return null;
          return {
            lamports: 2_039_280,
            owner: TOKEN_PROGRAM_ID.toBase58(),
            data: [pre ? preToken : postToken!, "base64"],
          };
        }
        return null;
      };
      const result =
        body.method === "getMultipleAccounts"
          ? { value: (body.params[0] as string[]).map((a) => acct(a, true)) }
          : { value: { err: null, accounts: body.params[1].accounts!.addresses.map((a) => acct(a, false)), innerInstructions: [] } };
      return { ok: true, status: 200, json: async () => ({ jsonrpc: "2.0", id: body.id, result }) };
    };
    return collectSimulationEvidence(new SolanaRpc("http://rpc.invalid", fetchImpl), Buffer.from(routerTx).toString("base64"), AGENT.toBase58(), accounts);
  }

  it("catches CPI delegate hijack (zero balance change) via collectSimulationEvidence", async () => {
    const pre = tokenAccountData({ mint: USDC, owner: AGENT, amount: 5_000_000n });
    const post = tokenAccountData({ mint: USDC, owner: AGENT, amount: 5_000_000n, delegate: MALLORY, delegatedAmount: 18446744073709551615n });
    const ev = await runRpcSim(pre, post);
    const d = await firewall({}, {}, Date.now).evaluate({ tx: routerTx, sessionId: "s", simulation: ev });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toEqual(["SIM_AUTHORITY_CHANGE"]);
  });

  it("catches CPI CloseAuthority hijack (zero balance change) via collectSimulationEvidence", async () => {
    const pre = tokenAccountData({ mint: USDC, owner: AGENT, amount: 5_000_000n });
    const post = tokenAccountData({ mint: USDC, owner: AGENT, amount: 5_000_000n, closeAuthority: MALLORY });
    const ev = await runRpcSim(pre, post);
    const d = await firewall({}, {}, Date.now).evaluate({ tx: routerTx, sessionId: "s", simulation: ev });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toEqual(["SIM_AUTHORITY_CHANGE"]);
  });

  it("catches CPI CloseAccount on a zero-balance agent token account", async () => {
    const pre = tokenAccountData({ mint: USDC, owner: AGENT, amount: 0n });
    const ev = await runRpcSim(pre, null);
    const d = await firewall({}, {}, Date.now).evaluate({ tx: routerTx, sessionId: "s", simulation: ev });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toEqual(["SIM_AUTHORITY_CHANGE"]);
  });

  it("catches CPI System::Assign changing agent wallet program owner", async () => {
    const pre = tokenAccountData({ mint: USDC, owner: AGENT, amount: 5_000_000n });
    const ev = await runRpcSim(pre, pre, EVIL_PROGRAM.toBase58());
    const d = await firewall({}, {}, Date.now).evaluate({ tx: routerTx, sessionId: "s", simulation: ev });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toEqual(["SIM_AUTHORITY_CHANGE"]);
  });

  it("rejects opaque simulation missing lamports snapshot, duplicate tokenBalances, and non-string invokedPrograms", async () => {
    const noLamports: SimulationEvidence = {
      transactionDigest: transactionDigest(routerTx),
      simulatedAtMs: T0,
      err: null,
      tokenBalances: [],
      invokedPrograms: [],
    };
    expect(codes(await firewall().evaluate({ tx: routerTx, sessionId: "s", simulation: noLamports }))).toEqual(["SIM_MALFORMED"]);

    const dupToken: SimulationEvidence = {
      transactionDigest: transactionDigest(routerTx),
      simulatedAtMs: T0,
      err: null,
      lamports: { pre: "5000000000", post: "5000000000" },
      tokenBalances: [
        { account: ata(AGENT).toBase58(), mint: USDC.toBase58(), owner: AGENT.toBase58(), pre: "10", post: "10" },
        { account: ata(AGENT).toBase58(), mint: USDC.toBase58(), owner: AGENT.toBase58(), pre: "10", post: "10" },
      ],
      invokedPrograms: [],
    };
    expect(codes(await firewall().evaluate({ tx: routerTx, sessionId: "s", simulation: dupToken }))).toEqual(["SIM_MALFORMED"]);

    const badInvoked = checkSimulation({
      tx: routerTx,
      now: T0,
      evidence: { ...dupToken, tokenBalances: [], invokedPrograms: [123 as unknown as string] },
      agent: AGENT.toBase58(),
      allowedPrograms: new Set(),
      cappedAssets: new Set(),
      decoded: new Map(),
      solOverhead: 0n,
      trustObserved: true,
    });
    expect(badInvoked).toMatchObject({ ok: false, code: "SIM_MALFORMED" });
  });

  it("refuses non-canonical base64 in RpcLookupResolver", async () => {
    const badRpc = new SolanaRpc("mock", async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        jsonrpc: "2.0",
        id: 1,
        result: { value: { owner: "AddressLookupTab1e1111111111111111111111111", lamports: 1, data: ["not-base64", "base58"] } },
      }),
    }));
    await expect(new RpcLookupResolver(badRpc).resolve(ALT_ADDR.toBase58())).rejects.toThrow(/Invalid lookup table encoding/);
  });
});

describe("red-team: PDA isOnCurve & Ed25519 intent cryptographic hardening", () => {
  it("isOnCurve matches @solana/web3.js PublicKey.isOnCurve on non-canonical y >= p and x=0 sign=1", () => {
    const P = (1n << 255n) - 19n;
    const le = (n: bigint) => {
      const b = new Uint8Array(32);
      for (let i = 0; i < 32; i++, n >>= 8n) b[i] = Number(n & 0xffn);
      return b;
    };
    const cases: Uint8Array[] = [
      le(0n),
      le(1n),
      (() => { const b = le(1n); b[31] = (b[31] ?? 0) | 0x80; return b; })(),
      le(2n),
      le(P - 1n),
      (() => { const b = le(P - 1n); b[31] = (b[31] ?? 0) | 0x80; return b; })(),
      le(P),
      le(P + 1n),
      new Uint8Array(32).fill(0xff),
    ];
    for (const c of cases) {
      expect(isOnCurve(c)).toBe(PublicKey.isOnCurve(c));
    }
    expect(() => createProgramAddress(Array.from({ length: 17 }, () => Uint8Array.of(1)), TOKEN_PROGRAM_ID.toBase58())).toThrow(/16 seeds/);
  });

  it("verifyEd25519 rejects forged (R=identity, S=0) on small-order torsion keys that OpenSSL accepts", () => {
    const idPk = new Uint8Array(32);
    idPk[0] = 1;
    const fakeSig = new Uint8Array(64);
    fakeSig[0] = 1; // R = identity, S = 0
    expect(verifyEd25519(encodeBase58(idPk), new TextEncoder().encode("forged-intent"), encodeBase58(fakeSig))).toBe(false);

    // Extra outer fields and arrays on SignedIntent are rejected
    const signer = intentSigner();
    const valid = signIntent(signer, makeIntent());
    expect(() =>
      verifySignedIntent({ ...valid, injected: true }, {
        trustedSigners: [signer.publicKey],
        cluster: "devnet",
        agent: AGENT.toBase58(),
        sessionId: "sess-1",
        now: T0,
        maxTtlMs: 600_000,
        lastNonce: undefined,
      }),
    ).toThrow(/signed intent fields/);
    expect(() =>
      verifySignedIntent([], {
        trustedSigners: [signer.publicKey],
        cluster: "devnet",
        agent: AGENT.toBase58(),
        sessionId: "sess-1",
        now: T0,
        maxTtlMs: 600_000,
        lastNonce: undefined,
      }),
    ).toThrow(/missing/);
  });
});

describe("red-team: Wire, ALT, Policy, Audit, State, Grok, MCP & CLI hardening", () => {
  it("wire & ALT parsers reject non-Uint8Array, oversized ALTs (>256 entries), and invalid resolver outputs", async () => {
    expect(() => decodeTransaction(null as unknown as Uint8Array)).toThrow(WireError);
    expect(() => decodeMessage("abc" as unknown as Uint8Array)).toThrow(WireError);

    const tooMany = Buffer.alloc(56 + 257 * 32);
    tooMany.writeUInt32LE(1, 0);
    tooMany.writeBigUInt64LE(18446744073709551615n, 4);
    expect(() => parseLookupTableAccount(tooMany)).toThrow(/256 addresses/);

    const badFlag = Buffer.alloc(56 + 32);
    badFlag.writeUInt32LE(1, 0);
    badFlag.writeBigUInt64LE(18446744073709551615n, 4);
    badFlag[21] = 2;
    expect(() => parseLookupTableAccount(badFlag)).toThrow(/authority flag/);

    const staticRes = new StaticLookupResolver({});
    expect(await staticRes.resolve("toString")).toBeUndefined();

    const msg = decodeTransaction(v0Tx([SystemProgram.transfer({ fromPubkey: AGENT, toPubkey: ALICE, lamports: 1 })], [lut(ALT_ADDR, [ALICE])])).message;
    await expect(resolveAccounts(msg, { resolve: async () => ({ addresses: ["SOL"], deactivationSlot: 18446744073709551615n }) })).rejects.toThrow(/invalid or missing/);
  });

  it("parsePolicy rejects non-boolean requireIntent and unknown fields inside caps/extraPrograms", () => {
    expect(() => parsePolicy({ ...BASE_POLICY, intentSigners: [ALICE.toBase58()], requireIntent: "true" })).toThrow(PolicyError);
    expect(() => parsePolicy({ ...BASE_POLICY, caps: { SOL: { perTx: "10", hourly: "20", daily: "30", holdAbvoe: "5" } } })).toThrow(/unknown cap field/);
    expect(() => parsePolicy({ ...BASE_POLICY, caps: [] })).toThrow(PolicyError);
    expect(() => parsePolicy({ ...BASE_POLICY, extraPrograms: "bad" })).toThrow(PolicyError);
    expect(() => parsePolicy({ ...BASE_POLICY, extraPrograms: [{ programId: ROUTER.toBase58(), typo: 1 }] })).toThrow(/unknown extraPrograms field/);
  });

  it("verifyChain catches null entries and injected unhashed top-level keys without crashing", () => {
    const log = new AuditLog();
    const entry = log.append({ type: "test" }, T0);
    expect(verifyChain([null as unknown as typeof entry])).toMatchObject({ ok: false, brokenAt: 0 });
    expect(verifyChain([{ ...entry, smuggled: "evil" } as unknown as typeof entry])).toMatchObject({ ok: false, brokenAt: 0 });
  });

  it("FirewallState rejects corrupt snapshots and resists prototype keys in pendingHoldSpend", () => {
    expect(() => new FirewallState({ load: () => ({ spends: "bad" } as never), save: () => {} })).toThrow(/corrupt state/);
    const st = new FirewallState();
    st.addHold({
      id: "h1",
      createdAt: T0,
      expiresAt: T0 + 10_000,
      sessionId: "s",
      txHash: "00".repeat(32),
      txBase64: "",
      reasons: [],
      spend: { SOL: "10" },
      status: "pending",
    });
    expect(st.pendingHoldSpend("toString", T0)).toBe(0n);
  });

  it("guardGrokToolCalls ignores Object.prototype pollution on requiredArgs and idempotencyKey", () => {
    const grokPolicy = parseGrokToolPolicy({
      allowedTools: {
        transfer: {
          requiredArgs: ["to", "amount"],
          allowedArgs: ["to", "amount", "idempotencyKey"],
          requireIdempotencyKey: true,
        },
      },
    });
    const proto = Object.prototype as Record<string, unknown>;
    proto.amount = "1";
    proto.idempotencyKey = "polluted-key";
    try {
      const res = guardGrokToolCalls(
        {
          id: "resp-1",
          choices: [{
            message: {
              role: "assistant",
              tool_calls: [{ id: "tc-1", type: "function", function: { name: "transfer", arguments: '{"to":"alice"}' } }],
            },
          }],
        },
        grokPolicy,
      );
      expect(res.allowed).toBe(false);
      expect(res.decisions[0]!.reasons.map((r) => r.code)).toContain("MISSING_ARGUMENT");
      expect(res.decisions[0]!.reasons.map((r) => r.code)).toContain("IDEMPOTENCY_KEY_REQUIRED");
    } finally {
      delete proto.amount;
      delete proto.idempotencyKey;
    }
  });

  it("MCP server enforces strict schema (additionalProperties: false), bounds, firewall clock, and strict stdio JSON", async () => {
    const signer = intentSigner();
    const clock = manualClock(T0);
    const fw = firewall({ intentSigners: [signer.publicKey] }, {}, clock.now);
    const srv = new OpenGuardMcpServer(fw);

    // Extra injected argument rejected with -32602
    expect(await srv.handle({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "openguard_quote_policy", arguments: { injected: true } },
    })).toMatchObject({ error: { code: -32602 } });

    // Non-object arguments & invalid JSON-RPC id rejected
    expect(await srv.handle({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "openguard_quote_policy", arguments: "not-an-object" },
    })).toMatchObject({ error: { code: -32602 } });
    expect(await srv.handle({ jsonrpc: "2.0", id: { bad: true }, method: "ping" })).toMatchObject({ error: { code: -32600 } });

    // Negative seq violates minimum: 0; control chars in sessionId rejected; non-string idempotencyKey rejected
    const negSeq = (await srv.handle({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "openguard_audit_receipt", arguments: { seq: -1 } },
    })) as { result: { isError: boolean } };
    expect(negSeq.result.isError).toBe(true);

    const ctrlSession = (await srv.handle({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "openguard_revoke_session", arguments: { sessionId: "s\x00evil" } },
    })) as { result: { isError: boolean } };
    expect(ctrlSession.result.isError).toBe(true);

    const badIdem = (await srv.handle({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "openguard_simulate_tx", arguments: { tx: "AAAA", sessionId: "s", idempotencyKey: 123 } },
    })) as { result: { isError: boolean } };
    expect(badIdem.result.isError).toBe(true);

    // openguard_verify_intent honors firewall's custom clock (T0) instead of Date.now()
    const intent = signIntent(signer, makeIntent());
    const ver = (await srv.handle({
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: { name: "openguard_verify_intent", arguments: { intent, sessionId: "sess-1" } },
    })) as { result: { content: { text: string }[]; isError: boolean } };
    expect(ver.result.isError).toBe(false);
    expect(JSON.parse(ver.result.content[0]!.text)).toMatchObject({ valid: true });

    // Stdio serve() rejects duplicate JSON keys and __proto__ injection
    const input = new PassThrough();
    const output = new PassThrough();
    const chunks: string[] = [];
    output.on("data", (c: Buffer) => chunks.push(c.toString()));
    const done = srv.serve(input, output);
    input.write('{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/list"}\n');
    input.write('{"jsonrpc":"2.0","id":2,"method":"ping","__proto__":{"polluted":true}}\n');
    input.end();
    await done;
    const lines = chunks.join("").trim().split("\n").map((l) => JSON.parse(l) as { error?: { code: number } });
    expect(lines).toHaveLength(2);
    expect(lines[0]!.error?.code).toBe(-32700);
    expect(lines[1]!.error?.code).toBe(-32700);
  });

  it("CLI rejects duplicate flags, extra positional args, and reports corrupt audit.jsonl cleanly", async () => {
    const dir = mkdtempSync(join(tmpdir(), "openguard-cli-rt-"));
    const log = console.log;
    const out: string[] = [];
    console.log = (s: string) => out.push(s);
    try {
      const policyFile = join(dir, "policy.json");
      writeFileSync(policyFile, JSON.stringify(BASE_POLICY));
      await expect(main(["check", "--policy", policyFile, "--policy", policyFile, "--tx", "AAAA", "--session", "s"])).rejects.toThrow(/duplicate option/);
      await expect(main(["decode", "extra", "--tx", "AAAA"])).rejects.toThrow(/unexpected argument/);

      writeFileSync(join(dir, "audit.jsonl"), "{corrupt-json\n");
      expect(await main(["audit", "verify", "--state", dir])).toBe(1);
      expect(JSON.parse(out.at(-1)!)).toMatchObject({ ok: false, brokenAt: 0 });
    } finally {
      console.log = log;
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("red-team: P1 regressions (CPI delegate escalation, ATA SOL-drain intent bypass, pre-auth RPC, RPC URL redaction)", () => {
  it("blocks CPI delegate amount escalation (1-unit decoded Approve + opaque CPI setting u64::MAX)", async () => {
    const tx = v0Tx([
      createApproveCheckedInstruction(ata(AGENT), USDC, DELEGATE, AGENT, 1n, 6),
      opaque(ROUTER, [AGENT, ata(AGENT)]),
    ]);
    const sim: SimulationEvidence = {
      transactionDigest: transactionDigest(tx),
      simulatedAtMs: T0,
      err: null,
      lamports: { pre: "5000000000", post: "4999995000" },
      tokenBalances: [
        {
          account: ata(AGENT).toBase58(),
          mint: USDC.toBase58(),
          owner: AGENT.toBase58(),
          postOwner: AGENT.toBase58(),
          pre: "50000000",
          post: "50000000",
          delegate: null,
          postDelegate: DELEGATE.toBase58(),
          delegatedAmount: "0",
          postDelegatedAmount: "18446744073709551615",
        },
      ],
      invokedPrograms: [TOKEN_PROGRAM_ID.toBase58()],
    };
    const d = await firewall().evaluate({ tx, sessionId: "s", simulation: sim });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toContain("SIM_AUTHORITY_CHANGE");
  });

  it("blocks CPI cross-account delegate hijack (decoded Approve on USDC ATA + opaque CPI approving DELEGATE on USDG ATA)", async () => {
    const usdgAta = ata(AGENT, USDG);
    const tx = v0Tx([
      createApproveCheckedInstruction(ata(AGENT, USDC), USDC, DELEGATE, AGENT, 1n, 6),
      opaque(ROUTER, [AGENT, usdgAta]),
    ]);
    const sim: SimulationEvidence = {
      transactionDigest: transactionDigest(tx),
      simulatedAtMs: T0,
      err: null,
      lamports: { pre: "5000000000", post: "4999995000" },
      tokenBalances: [
        {
          account: ata(AGENT, USDC).toBase58(),
          mint: USDC.toBase58(),
          owner: AGENT.toBase58(),
          postOwner: AGENT.toBase58(),
          pre: "50000000",
          post: "50000000",
          delegate: null,
          postDelegate: DELEGATE.toBase58(),
          delegatedAmount: "0",
          postDelegatedAmount: "1",
        },
        {
          account: usdgAta.toBase58(),
          mint: USDG.toBase58(),
          owner: AGENT.toBase58(),
          postOwner: AGENT.toBase58(),
          pre: "50000000",
          post: "50000000",
          delegate: null,
          postDelegate: DELEGATE.toBase58(),
          delegatedAmount: "0",
          postDelegatedAmount: "1000000",
        },
      ],
      invokedPrograms: [TOKEN_PROGRAM_ID.toBase58()],
    };
    const d = await firewall().evaluate({ tx, sessionId: "s", simulation: sim });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toContain("SIM_AUTHORITY_CHANGE");
  });

  it("blocks repeated non-agent CreateIdempotent ATA SOL-drain intent-binding bypass under opaque programs", async () => {
    const signer = intentSigner();
    const fw = firewall({ intentSigners: [signer.publicKey] });
    const intent = signIntent(signer, makeIntent({ asset: USDC.toBase58(), maxAmount: "2000000" }));
    const createAlice = createAssociatedTokenAccountIdempotentInstruction(AGENT, ata(ALICE), ALICE, USDC);
    const tx = v0Tx([
      createAlice,
      createAlice,
      createAlice,
      createTransferCheckedInstruction(ata(AGENT), USDC, ata(ALICE), AGENT, 1_000_000n, 6),
      opaque(ROUTER, [AGENT, MALLORY]),
    ]);
    // Alice's ATA already exists (0 lamports rent), while ROUTER steals 6,000,000 lamports of SOL.
    const sim: SimulationEvidence = {
      transactionDigest: transactionDigest(tx),
      simulatedAtMs: T0,
      err: null,
      lamports: { pre: "5000000000", post: String(5_000_000_000 - 5_000 - 6_000_000) },
      tokenBalances: [
        { account: ata(AGENT).toBase58(), mint: USDC.toBase58(), owner: AGENT.toBase58(), pre: "10000000", post: "9000000" },
      ],
      invokedPrograms: [SystemProgram.programId.toBase58()],
    };
    const d = await fw.evaluate({ tx, sessionId: "sess-1", intent, simulation: sim });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toContain("INTENT_BINDING");
  });

  it("blocks single non-agent CreateIdempotent ATA masking 2M lamport opaque SOL drain AND deduplicates non-opaque CreateIdempotent", async () => {
    const signer = intentSigner();
    const fw = firewall({ intentSigners: [signer.publicKey] });
    const intent = signIntent(signer, makeIntent({ asset: USDC.toBase58(), maxAmount: "2000000" }));
    const createAlice = createAssociatedTokenAccountIdempotentInstruction(AGENT, ata(ALICE), ALICE, USDC);

    // 1. Single CreateIdempotent + opaque program stealing 2,000,000 lamports SOL
    const txOpaque = v0Tx([
      createAlice,
      createTransferCheckedInstruction(ata(AGENT), USDC, ata(ALICE), AGENT, 1_000_000n, 6),
      opaque(ROUTER, [AGENT, MALLORY]),
    ]);
    const simOpaque: SimulationEvidence = {
      transactionDigest: transactionDigest(txOpaque),
      simulatedAtMs: T0,
      err: null,
      lamports: { pre: "5000000000", post: String(5_000_000_000 - 5_000 - 2_000_000) },
      tokenBalances: [
        { account: ata(AGENT).toBase58(), mint: USDC.toBase58(), owner: AGENT.toBase58(), pre: "10000000", post: "9000000" },
      ],
      invokedPrograms: [SystemProgram.programId.toBase58()],
    };
    const dOpaque = await fw.evaluate({ tx: txOpaque, sessionId: "sess-1", intent, simulation: simOpaque });
    expect(dOpaque.verdict).toBe("Reject");
    expect(codes(dOpaque)).toContain("INTENT_BINDING");

    // 2. Non-opaque repeated CreateIdempotent cannot inflate decoded SOL spend to hide 5M lamport simulation outflow
    const txDup = legacyTx([createAlice, createAlice, createAlice]);
    const simDup: SimulationEvidence = {
      transactionDigest: transactionDigest(txDup),
      simulatedAtMs: T0,
      err: null,
      lamports: { pre: "5000000000", post: String(5_000_000_000 - 5_000 - 5_000_000) },
      tokenBalances: [],
      invokedPrograms: [],
    };
    const dDup = await firewall().evaluate({ tx: txDup, sessionId: "s", simulation: simDup });
    expect(dDup.verdict).toBe("Reject");
    expect(codes(dDup)).toEqual(["SIM_HIDDEN_OUTFLOW"]);
  });

  it("does not fire outbound ALT or Token-2022 mint RPC calls before local revocation, replay, retry-storm, or signer checks", async () => {
    let altCalls = 0;
    let mintCalls = 0;
    const aliceT22Ata = ata(ALICE, USDC, TOKEN_2022_PROGRAM_ID);
    const fw = new Firewall({
      policy: policy({ maxAttemptsPerWindow: 2 }),
      lookupResolver: {
        async resolve() {
          altCalls++;
          return { addresses: [aliceT22Ata.toBase58(), ALICE.toBase58()], deactivationSlot: 18446744073709551615n };
        },
      },
      mintResolver: async () => {
        mintCalls++;
        const data = Buffer.alloc(82);
        data[45] = 1;
        return { owner: TOKEN_2022_PROGRAM_ID.toBase58(), data };
      },
      clock: () => T0,
    });

    const t22Tx = v0Tx(
      [
        createTransferCheckedInstruction(
          ata(AGENT, USDC, TOKEN_2022_PROGRAM_ID),
          USDC,
          aliceT22Ata,
          AGENT,
          1n,
          6,
          [],
          TOKEN_2022_PROGRAM_ID,
        ),
      ],
      [lut(ALT_ADDR, [aliceT22Ata, ALICE])],
    );

    // 1. Revoked session -> 0 RPC calls
    fw.revokeSession("revoked-sess", "compromised");
    const rRevoked = await fw.evaluate({ tx: t22Tx, sessionId: "revoked-sess" });
    expect(codes(rRevoked)).toEqual(["SESSION_REVOKED"]);
    expect(altCalls).toBe(0);
    expect(mintCalls).toBe(0);

    // 2. Agent not a signer -> 0 RPC calls
    const foreignTx = v0Tx(
      [SystemProgram.transfer({ fromPubkey: MALLORY, toPubkey: ALICE, lamports: 1 })],
      [lut(ALT_ADDR, [ALICE])],
      MALLORY,
    );
    const rForeign = await fw.evaluate({ tx: foreignTx, sessionId: "live-sess" });
    expect(codes(rForeign)).toEqual(["AGENT_NOT_SIGNER"]);
    expect(altCalls).toBe(0);
    expect(mintCalls).toBe(0);

    // 3. First valid call resolves ALT + mint (1 call each); replay must make 0 additional RPC calls
    const rFirst = await fw.evaluate({ tx: t22Tx, sessionId: "live-sess" });
    expect(rFirst.verdict).toBe("AutoApprove");
    expect(altCalls).toBe(1);
    expect(mintCalls).toBe(1);

    const rReplay = await fw.evaluate({ tx: t22Tx, sessionId: "live-sess" });
    expect(codes(rReplay)).toEqual(["REPLAY"]);
    expect(altCalls).toBe(1);
    expect(mintCalls).toBe(1);

    // 4. Retry storm (3rd attempt past maxAttemptsPerWindow=2) must make 0 additional RPC calls
    const rStorm = await fw.evaluate({ tx: t22Tx, sessionId: "live-sess" });
    expect(codes(rStorm)).toEqual(["RETRY_STORM"]);
    expect(altCalls).toBe(1);
    expect(mintCalls).toBe(1);
  });

  it("redacts API keys, query params, userinfo credentials, and path tokens from single-endpoint SolanaRpc errors", async () => {
    const heliusVal = ["demo", "helius", "000111"].join("-");
    const qnUser = ["rpc", "user"].join("");
    const qnPass = ["demo", "pass", "000222"].join("-");
    const qnPath = ["demo", "path", "000333"].join("-");
    const alchVal = ["demo", "alch", "000444"].join("-");
    const bearerVal = ["demo", "bearer", "000555"].join("-");

    const fixtures = [
      {
        url: `https://mainnet.helius-rpc.com/?api-key=${heliusVal}`,
        mustNotAppear: [heliusVal],
      },
      {
        url: `https://${qnUser}:${qnPass}@my-node.quiknode.pro/${qnPath}/`,
        mustNotAppear: [qnUser, qnPass, qnPath],
      },
      {
        url: `https://solana-mainnet.g.alchemy.com/v2/${alchVal}`,
        mustNotAppear: [alchVal],
      },
    ];

    for (const tc of fixtures) {
      const rpc = new SolanaRpc(tc.url, async (u) => {
        throw new TypeError(`fetch failed: request to ${u} failed (Authorization: Bearer ${bearerVal})`);
      });
      let caught: unknown;
      try {
        await rpc.call("getSlot", []);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(Error);
      const msg = (caught as Error).message;
      for (const s of tc.mustNotAppear) {
        expect(msg).not.toContain(s);
      }
      expect(msg).not.toContain(bearerVal);
      expect((caught as Error).cause).toBeUndefined();
    }
  });
});
