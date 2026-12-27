// Regression fixtures for the R1 external security review.
//
//   P1-a  ata_create rent laundering: agent-paid rent for an attacker-owned ATA
//         used to be "overhead", outside every SOL cap, allowlist and intent.
//   P1-b  spl_approve coupling: delegate allowances were checked one instruction
//         at a time and never reached rolling caps, hold headroom or intents.
//   P1-c  opaque programs: a zero-delta simulation used to AutoApprove a program
//         that may only change state (a delegate, a withdraw authority).
//   Ops   no caller-supplied clock; approveHold re-checks perTx.
//
// Every exploit fixture must end in Reject or HoldForHuman. Never AutoApprove.

import { describe, expect, it } from "vitest";
import { PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import {
  TOKEN_PROGRAM_ID,
  createApproveCheckedInstruction,
  createAssociatedTokenAccountIdempotentInstruction,
  createTransferCheckedInstruction,
  getAssociatedTokenAddressSync,
} from "@solana/spl-token";
import { Firewall, type Decision, type EvaluateRequest } from "../src/firewall.js";
import { AuditLog } from "../src/audit.js";
import { transactionDigest, type SimulationEvidence } from "../src/simulation.js";
import {
  AGENT,
  ALICE,
  BASE_POLICY,
  DELEGATE,
  MALLORY,
  ROUTER,
  T0,
  USDC,
  firewall,
  intentSigner,
  key,
  legacyTx,
  makeIntent,
  manualClock,
  memo,
  opaque,
  policy,
  signIntent,
  v0Tx,
} from "./helpers.js";

const SOL = 1_000_000_000;
const RENT = 2_100_000; // ATA_RENT_ALLOWANCE in src/firewall.ts
const ata = (owner: PublicKey, mint = USDC) => getAssociatedTokenAddressSync(mint, owner, false, TOKEN_PROGRAM_ID);
const createAta = (owner: PublicKey, mint = USDC) => createAssociatedTokenAccountIdempotentInstruction(AGENT, ata(owner, mint), owner, mint);
const send = (to: PublicKey, lamports: number) => SystemProgram.transfer({ fromPubkey: AGENT, toPubkey: to, lamports: BigInt(lamports) });
const usdc = (to: PublicKey, amount: bigint) => createTransferCheckedInstruction(ata(AGENT), USDC, ata(to), AGENT, amount, 6);
const approve = (amount: bigint, delegate = DELEGATE) => createApproveCheckedInstruction(ata(AGENT), USDC, delegate, AGENT, amount, 6);
const codes = (d: Decision) => d.reasons.map((r) => r.code);
const orchestrator = intentSigner();

/** Small SOL caps so rent-sized drains hit them quickly. */
const tightSol = (over: Record<string, unknown> = {}) => ({
  caps: {
    ...BASE_POLICY.caps,
    SOL: { perTx: "5000000", hourly: "10000000", daily: "20000000", holdAbove: "5000000" },
  },
  ...over,
});

describe("R1 P1-a: ata_create rent for someone else's ATA is SOL spend", () => {
  it("counts rent paid for an attacker-owned ATA as SOL spend", async () => {
    const d = await firewall().evaluate({ tx: legacyTx([createAta(MALLORY)]), sessionId: "s" });
    expect(d.spend).toEqual({ SOL: String(RENT) });
  });

  it("does not count rent for the agent's own ATA (the agent keeps it)", async () => {
    const d = await firewall().evaluate({ tx: legacyTx([createAta(AGENT)]), sessionId: "s" });
    expect(d.verdict).toBe("AutoApprove");
    expect(d.spend).toEqual({});
  });

  it("rejects a batch of attacker ATAs that sums past the SOL per-tx cap", async () => {
    const tx = v0Tx([createAta(MALLORY, key(50)), createAta(MALLORY, key(51)), createAta(MALLORY, key(52))]);
    const d = await firewall(tightSol()).evaluate({ tx, sessionId: "s" });
    expect(codes(d)).toContain("CAP_PER_TX");
  });

  it("repeated single-ATA transactions run into the rolling hourly cap", async () => {
    const fw = firewall(tightSol(), {}, () => T0);
    const verdicts: string[] = [];
    for (let i = 0; i < 6; i++) {
      const d = await fw.evaluate({ tx: legacyTx([createAta(MALLORY, key(60 + i))]), sessionId: "s" });
      verdicts.push(d.verdict === "AutoApprove" ? "ok" : codes(d)[0]!);
    }
    // 4 x 2.1M = 8.4M fits under 10M; the 5th would reach 10.5M.
    expect(verdicts).toEqual(["ok", "ok", "ok", "ok", "CAP_HOURLY", "CAP_HOURLY"]);
  });

  it("applies the recipient allowlist to the ATA owner", async () => {
    const fw = firewall({ recipientAllowlist: [ALICE.toBase58()], unknownRecipient: "reject" });
    expect(codes(await fw.evaluate({ tx: legacyTx([createAta(MALLORY)]), sessionId: "s" }))).toEqual(["UNKNOWN_RECIPIENT"]);
  });

  it("cannot piggyback an attacker ATA onto a valid USDC intent", async () => {
    const fw = firewall({ intentSigners: [orchestrator.publicKey] });
    const intent = signIntent(orchestrator, makeIntent({ asset: USDC.toBase58(), maxAmount: "2000000" }));
    const tx = legacyTx([createAta(ALICE), usdc(ALICE, 1_000_000n), createAta(MALLORY, key(70))]);
    const d = await fw.evaluate({ tx, sessionId: "sess-1", intent });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toContain("INTENT_BINDING");
  });

  it("still lets an intent pay rent for the recipient's own ATA of the intent mint", async () => {
    const fw = firewall({ intentSigners: [orchestrator.publicKey] });
    const intent = signIntent(orchestrator, makeIntent({ asset: USDC.toBase58(), maxAmount: "2000000" }));
    const d = await fw.evaluate({ tx: legacyTx([createAta(ALICE), usdc(ALICE, 1_000_000n)]), sessionId: "sess-1", intent });
    expect(d.verdict).toBe("AutoApprove");
    expect(d.spend).toEqual({ SOL: String(RENT), [USDC.toBase58()]: "1000000" });
  });

  it("an intent does not cover the recipient's ATA for a different mint", async () => {
    const fw = firewall({ intentSigners: [orchestrator.publicKey] });
    const intent = signIntent(orchestrator, makeIntent({ asset: USDC.toBase58(), maxAmount: "2000000" }));
    const d = await fw.evaluate({ tx: legacyTx([createAta(ALICE, key(71)), usdc(ALICE, 1_000_000n)]), sessionId: "sess-1", intent });
    expect(codes(d)).toContain("INTENT_BINDING");
  });

  it("agrees with simulation: real rent leaving the wallet is not flagged as hidden outflow", async () => {
    const sim: SimulationEvidence = {
      simulatedAtMs: T0, transactionDigest: transactionDigest(legacyTx([createAta(ALICE), usdc(ALICE, 1_000_000n)])),
      err: null,
      lamports: { pre: "5000000000", post: String(5_000_000_000 - 5_000 - 2_039_280) },
      tokenBalances: [{ account: ata(AGENT).toBase58(), mint: USDC.toBase58(), owner: AGENT.toBase58(), pre: "100000000", post: "99000000" }],
      invokedPrograms: [SystemProgram.programId.toBase58(), TOKEN_PROGRAM_ID.toBase58()],
    };
    const d = await firewall({ recipientAllowlist: [ALICE.toBase58()] }).evaluate({
      tx: legacyTx([createAta(ALICE), usdc(ALICE, 1_000_000n)]),
      sessionId: "s",
      simulation: sim,
    });
    expect(d.verdict).toBe("AutoApprove");
  });
});

describe("R1 P1-b: spl_approve allowances count as spend", () => {
  it("sums several approvals in one transaction against the per-tx cap", async () => {
    // Each 60 USDC is under the 100 USDC per-tx cap; together they are not.
    const d = await firewall().evaluate({ tx: legacyTx([approve(60_000_000n), approve(60_000_000n)]), sessionId: "s" });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toContain("CAP_PER_TX");
  });

  it("a held approval reserves headroom and is recorded when a human approves it", async () => {
    const fw = firewall({}, {}, () => T0);
    const d = await fw.evaluate({ tx: legacyTx([approve(90_000_000n)]), sessionId: "s" });
    expect(d.verdict).toBe("HoldForHuman");
    expect(d.spend).toEqual({ [USDC.toBase58()]: "90000000" });
    expect(fw.remaining(T0)[USDC.toBase58()]!.hourly).toBe("160000000");
    expect(fw.approveHold(d.holdId!, "joey", T0 + 1).verdict).toBe("AutoApprove");
    expect(fw.state.usage(USDC.toBase58(), T0 + 1).hourly).toBe(90_000_000n);
  });

  it("approvals across transactions run into the rolling hourly cap", async () => {
    const fw = firewall({}, {}, () => T0);
    const verdicts: string[] = [];
    for (let i = 0; i < 3; i++) {
      const d = await fw.evaluate({ tx: legacyTx([approve(90_000_000n), memo(`a${i}`)]), sessionId: "s" });
      verdicts.push(d.verdict === "Reject" ? codes(d)[0]! : d.verdict);
    }
    expect(verdicts).toEqual(["HoldForHuman", "HoldForHuman", "CAP_HOURLY"]);
  });

  it("cannot piggyback an approval onto an unrelated SOL intent", async () => {
    const fw = firewall({ intentSigners: [orchestrator.publicKey] });
    const intent = signIntent(orchestrator, makeIntent());
    const d = await fw.evaluate({ tx: legacyTx([send(ALICE, 1000), approve(1_000_000n)]), sessionId: "sess-1", intent });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toContain("INTENT_BINDING");
  });

  it("does not double-gate an approved delegate through the recipient allowlist", async () => {
    const fw = firewall({ recipientAllowlist: [ALICE.toBase58()], unknownRecipient: "reject" });
    const d = await fw.evaluate({ tx: legacyTx([approve(1_000_000n)]), sessionId: "s" });
    expect(codes(d)).toEqual(["HOLD_APPROVE"]);
  });
});

describe("R1 P1-c: opaque programs need simulation and a human", () => {
  const routerTx = () => v0Tx([opaque(ROUTER, [AGENT, ata(AGENT)])]);
  const zeroDelta: SimulationEvidence = {
    simulatedAtMs: T0, transactionDigest: transactionDigest(routerTx()),
    err: null,
    lamports: { pre: "5000000000", post: "5000000000" },
    tokenBalances: [{ account: ata(AGENT).toBase58(), mint: USDC.toBase58(), owner: AGENT.toBase58(), pre: "5", post: "5" }],
    invokedPrograms: [TOKEN_PROGRAM_ID.toBase58()],
  };

  it("rejects an opaque program without simulation evidence", async () => {
    expect(codes(await firewall().evaluate({ tx: routerTx(), sessionId: "s" }))).toEqual(["OPAQUE_REQUIRES_SIMULATION"]);
  });

  it("holds an opaque program whose simulation shows no balance change", async () => {
    const d = await firewall().evaluate({ tx: routerTx(), sessionId: "s", simulation: zeroDelta });
    expect(d.verdict).toBe("HoldForHuman");
    expect(codes(d)).toEqual(["HOLD_OPAQUE_PROGRAM"]);
  });

  it("holds an opaque program next to a decoded transfer even when simulation matches", async () => {
    const tx = v0Tx([send(ALICE, 1000), opaque(ROUTER, [AGENT, ata(AGENT)])]);
    const d = await firewall().evaluate({ tx, sessionId: "s", simulation: { ...zeroDelta, transactionDigest: transactionDigest(tx) } });
    expect(d.verdict).toBe("HoldForHuman");
    expect(codes(d)).toContain("HOLD_OPAQUE_PROGRAM");
  });
});

describe("R1 operational fixes", () => {
  it("ignores a caller-supplied `now`: time only comes from FirewallOptions.clock", async () => {
    const fw = firewall({}, {}, () => T0);
    for (let i = 0; i < 5; i++) await fw.evaluate({ tx: legacyTx([send(ALICE, 0.4 * SOL), memo(`c${i}`)]), sessionId: "s" });
    // An MCP client or prompt-injected agent tries to jump two days ahead.
    const spoofed = { tx: legacyTx([send(ALICE, 0.4 * SOL)]), sessionId: "s", now: T0 + 48 * 3_600_000 } as unknown as EvaluateRequest;
    expect(codes(await fw.evaluate(spoofed))).toContain("CAP_HOURLY");
  });

  it("approveHold re-checks perTx when policy was tightened while the hold was pending", async () => {
    const clock = manualClock();
    const fw = firewall({}, {}, clock.now);
    const d = await fw.evaluate({ tx: legacyTx([send(ALICE, 0.8 * SOL)]), sessionId: "s" });
    expect(d.verdict).toBe("HoldForHuman");
    // Operator restarts with a stricter policy on the same state.
    const tighter = new Firewall({
      policy: policy({ caps: { ...BASE_POLICY.caps, SOL: { perTx: "500000000", hourly: "2000000000", daily: "5000000000", holdAbove: "100000000" } } }),
      state: fw.state,
      audit: new AuditLog(),
      clock: clock.now,
    });
    clock.set(T0 + 1000);
    expect(codes(tighter.approveHold(d.holdId!, "joey"))).toEqual(["CAP_PER_TX"]);
    expect(fw.state.usage("SOL", T0 + 1000).hourly).toBe(0n);
  });
});

/** Exploit corpus: each entry is a full scenario (policy + request). None may AutoApprove. */
const opaquePayment = v0Tx([opaque(ROUTER, [AGENT, ata(AGENT)])]);
const hiddenDelegate = v0Tx([new TransactionInstruction({
  programId: ROUTER, keys: [{ pubkey: AGENT, isSigner: true, isWritable: true }], data: Buffer.from("set_delegate"),
})]);

const EXPLOITS: [string, () => Promise<Decision>][] = [
  ["ATA rent: attacker ATA with allowlist", () =>
    firewall({ recipientAllowlist: [ALICE.toBase58()] }).evaluate({ tx: legacyTx([createAta(MALLORY)]), sessionId: "s" })],
  ["ATA rent: batch over per-tx cap", () =>
    firewall(tightSol()).evaluate({ tx: v0Tx([createAta(MALLORY, key(80)), createAta(MALLORY, key(81)), createAta(MALLORY, key(82))]), sessionId: "s" })],
  ["ATA rent: after hourly cap is spent", async () => {
    const fw = firewall({}, {}, () => T0);
    for (let i = 0; i < 5; i++) await fw.evaluate({ tx: legacyTx([send(ALICE, 0.4 * SOL), memo(`h${i}`)]), sessionId: "s" });
    return fw.evaluate({ tx: legacyTx([createAta(MALLORY)]), sessionId: "s" });
  }],
  ["ATA rent: piggyback on USDC intent", () => {
    const intent = signIntent(orchestrator, makeIntent({ asset: USDC.toBase58(), maxAmount: "2000000" }));
    return firewall({ intentSigners: [orchestrator.publicKey] }).evaluate({
      tx: legacyTx([usdc(ALICE, 1_000_000n), createAta(MALLORY, key(83))]),
      sessionId: "sess-1",
      intent,
    });
  }],
  ["approve: split under per-tx cap", () =>
    firewall().evaluate({ tx: legacyTx([approve(60_000_000n), approve(60_000_000n)]), sessionId: "s" })],
  ["approve: piggyback on SOL intent", () =>
    firewall({ intentSigners: [orchestrator.publicKey] }).evaluate({
      tx: legacyTx([send(ALICE, 1000), approve(1_000_000n)]),
      sessionId: "sess-1",
      intent: signIntent(orchestrator, makeIntent()),
    })],
  ["opaque: no simulation", () => firewall().evaluate({ tx: opaquePayment, sessionId: "s" })],
  ["opaque: zero-delta simulation", () =>
    firewall().evaluate({
      tx: opaquePayment,
      sessionId: "s",
      simulation: { simulatedAtMs: T0, transactionDigest: transactionDigest(opaquePayment), err: null, lamports: { pre: "1", post: "1" }, tokenBalances: [], invokedPrograms: [] },
    })],
  ["opaque: zero-delta simulation hiding a state-only instruction", () =>
    firewall().evaluate({
      tx: hiddenDelegate,
      sessionId: "s",
      simulation: { simulatedAtMs: T0, transactionDigest: transactionDigest(hiddenDelegate), err: null, lamports: { pre: "1", post: "1" }, tokenBalances: [], invokedPrograms: [] },
    })],
];

describe("R1 exploit corpus", () => {
  it.each(EXPLOITS)("%s", async (name, run) => {
    const d = await run();
    const held = name === "ATA rent: attacker ATA with allowlist" || name.startsWith("opaque: zero-delta");
    expect(d.verdict).toBe(held ? "HoldForHuman" : "Reject");
    expect(d.reasons.map(r => r.code)).not.toContain("INTERNAL_ERROR");
  });
});
