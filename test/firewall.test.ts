import { describe, expect, it } from "vitest";
import { ComputeBudgetProgram, PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import {
  AuthorityType,
  TOKEN_2022_PROGRAM_ID,
  TOKEN_PROGRAM_ID,
  createApproveCheckedInstruction,
  createApproveInstruction,
  createAssociatedTokenAccountIdempotentInstruction,
  createCloseAccountInstruction,
  createSetAuthorityInstruction,
  createTransferCheckedInstruction,
  createTransferInstruction,
  getAssociatedTokenAddressSync,
} from "@solana/spl-token";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Firewall, type Decision } from "../src/firewall.js";
import { FileStore, FirewallState } from "../src/state.js";
import { AuditLog } from "../src/audit.js";
import {
  AGENT,
  ALICE,
  ALT_ADDR,
  DELEGATE,
  EVIL_PROGRAM,
  MALLORY,
  T0,
  USDC,
  USDG,
  firewall,
  key,
  legacyTx,
  lut,
  manualClock,
  memo,
  opaque,
  policy,
  v0Tx,
} from "./helpers.js";

const SOL = 1_000_000_000;
const send = (to: PublicKey, lamports: number | bigint, from: PublicKey = AGENT) =>
  SystemProgram.transfer({ fromPubkey: from, toPubkey: to, lamports: BigInt(lamports) });
const ata = (owner: PublicKey, mint = USDC, program = TOKEN_PROGRAM_ID) => getAssociatedTokenAddressSync(mint, owner, false, program);
const usdc = (to: PublicKey, amount: bigint) => createTransferCheckedInstruction(ata(AGENT), USDC, ata(to), AGENT, amount, 6);
const codes = (d: Decision) => d.reasons.map((r) => r.code);

describe("firewall: allowed traffic", () => {
  it("auto-approves a small SOL transfer and records the spend", async () => {
    const fw = firewall();
    const d = await fw.evaluate({ tx: legacyTx([send(ALICE, 0.1 * SOL)]), sessionId: "s" });
    expect(d.verdict).toBe("AutoApprove");
    expect(d.spend).toEqual({ SOL: "100000000" });
    expect(fw.remaining(T0 + 10).SOL!.hourly).toBe("1900000000");
  });

  it("auto-approves a USDC TransferChecked inside caps, with compute budget and memo", async () => {
    const fw = firewall();
    const tx = v0Tx([
      ComputeBudgetProgram.setComputeUnitLimit({ units: 50_000 }),
      ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 10_000 }),
      usdc(ALICE, 10_000_000n),
      memo("invoice 2211"),
    ]);
    const d = await fw.evaluate({ tx, sessionId: "s" });
    expect(d.verdict).toBe("AutoApprove");
    expect(d.spend).toEqual({ [USDC.toBase58()]: "10000000" });
  });

  it("resolves the mint of a plain Transfer from the agent's ATA", async () => {
    const d = await firewall().evaluate({ tx: legacyTx([createTransferInstruction(ata(AGENT), ata(ALICE), AGENT, 5n)]), sessionId: "s" });
    expect(d.verdict).toBe("AutoApprove");
    expect(d.spend).toEqual({ [USDC.toBase58()]: "5" });
  });

  it("resolves a recipient that is hidden behind an address lookup table", async () => {
    const tables = { [ALT_ADDR.toBase58()]: [ALICE.toBase58(), key(41).toBase58()] };
    const fw = firewall({ recipientAllowlist: [ALICE.toBase58()], unknownRecipient: "reject" }, tables);
    const d = await fw.evaluate({ tx: v0Tx([send(ALICE, 1000)], [lut(ALT_ADDR, [ALICE, key(41)])]), sessionId: "s" });
    expect(d.verdict).toBe("AutoApprove");
  });

  it("allows an idempotent ATA creation for the recipient followed by a transfer", async () => {
    const tx = v0Tx([createAssociatedTokenAccountIdempotentInstruction(AGENT, ata(ALICE), ALICE, USDC), usdc(ALICE, 1_000n)]);
    const d = await firewall({ recipientAllowlist: [ALICE.toBase58()] }).evaluate({ tx, sessionId: "s" });
    expect(d.verdict).toBe("AutoApprove");
  });

  it("dry runs never touch the ledger, replay guard, or holds", async () => {
    const fw = firewall();
    const tx = legacyTx([send(ALICE, 0.9 * SOL)]);
    for (let i = 0; i < 10; i++) expect((await fw.evaluate({ tx, sessionId: "s", dryRun: true })).verdict).toBe("HoldForHuman");
    expect(fw.remaining().SOL!.hourly).toBe("2000000000");
    expect(fw.state.listHolds(T0)).toHaveLength(0);
    expect((await fw.evaluate({ tx, sessionId: "s" })).verdict).toBe("HoldForHuman");
  });
});

describe("firewall: adversarial fixtures", () => {
  it("rejects a SOL drain above the per-tx cap", async () => {
    const d = await firewall().evaluate({ tx: legacyTx([send(MALLORY, 50 * SOL)]), sessionId: "s" });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toContain("CAP_PER_TX");
  });

  it("rejects a drain split across many small transfers in one transaction", async () => {
    const ixs = Array.from({ length: 12 }, () => send(MALLORY, 0.1 * SOL));
    const d = await firewall().evaluate({ tx: legacyTx(ixs), sessionId: "s" });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toContain("CAP_PER_TX");
  });

  it("rejects SPL SetAuthority hijack smuggled after a legitimate transfer", async () => {
    const tx = legacyTx([usdc(ALICE, 1n), createSetAuthorityInstruction(ata(AGENT), AGENT, AuthorityType.AccountOwner, MALLORY)]);
    const d = await firewall().evaluate({ tx, sessionId: "s" });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toEqual(["SET_AUTHORITY"]);
    expect(d.reasons[0]!.instruction).toBe(1);
  });

  it("rejects Token-2022 SetAuthority (CloseAccount authority) too", async () => {
    const ix = createSetAuthorityInstruction(ata(AGENT, USDC, TOKEN_2022_PROGRAM_ID), AGENT, AuthorityType.CloseAccount, MALLORY, [], TOKEN_2022_PROGRAM_ID);
    expect(codes(await firewall().evaluate({ tx: legacyTx([ix]), sessionId: "s" }))).toContain("SET_AUTHORITY");
  });

  it("rejects a CloseAccount drain to the attacker", async () => {
    const d = await firewall().evaluate({ tx: legacyTx([createCloseAccountInstruction(ata(AGENT), MALLORY, AGENT)]), sessionId: "s" });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toContain("CLOSE_ACCOUNT");
  });

  it("rejects a disguised unknown program that receives the Token program for CPI", async () => {
    const ix = opaque(EVIL_PROGRAM, [AGENT, ata(AGENT), TOKEN_PROGRAM_ID]);
    const d = await firewall().evaluate({ tx: v0Tx([memo("routine rebalance"), ix]), sessionId: "s" });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toContain("UNKNOWN_PROGRAM");
  });

  it("rejects an unlimited ApproveChecked delegation", async () => {
    const ix = createApproveCheckedInstruction(ata(AGENT), USDC, DELEGATE, AGENT, 18446744073709551615n, 6);
    const d = await firewall().evaluate({ tx: legacyTx([ix]), sessionId: "s" });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toContain("UNLIMITED_APPROVE");
  });

  it("rejects an Approve to a delegate that is not in policy", async () => {
    const d = await firewall().evaluate({ tx: legacyTx([createApproveInstruction(ata(AGENT), MALLORY, AGENT, 10n)]), sessionId: "s" });
    expect(codes(d)).toContain("APPROVE");
  });

  it("holds a bounded Approve to a known delegate for a human", async () => {
    const ix = createApproveCheckedInstruction(ata(AGENT), USDC, DELEGATE, AGENT, 1_000_000n, 6);
    const d = await firewall().evaluate({ tx: legacyTx([ix]), sessionId: "s" });
    expect(d.verdict).toBe("HoldForHuman");
    expect(codes(d)).toContain("HOLD_APPROVE");
  });

  it("rejects System Assign of the agent wallet", async () => {
    const d = await firewall().evaluate({ tx: legacyTx([SystemProgram.assign({ accountPubkey: AGENT, programId: MALLORY })]), sessionId: "s" });
    expect(codes(d)).toContain("ASSIGN_OWNER");
  });

  it("rejects durable-nonce transactions that would outlive the review window", async () => {
    const ix = SystemProgram.nonceAdvance({ noncePubkey: key(60), authorizedPubkey: AGENT });
    expect((await firewall().evaluate({ tx: legacyTx([ix, send(ALICE, 1)]), sessionId: "s" })).verdict).toBe("Reject");
  });

  it("rejects a retry storm of the same transaction", async () => {
    const fw = firewall({ maxAttemptsPerWindow: 3 });
    const tx = legacyTx([send(MALLORY, 50 * SOL)]);
    const verdicts: string[] = [];
    for (let i = 0; i < 6; i++) verdicts.push(codes(await fw.evaluate({ tx, sessionId: "s" }))[0]!);
    expect(verdicts.slice(0, 3)).toEqual(["CAP_PER_TX", "CAP_PER_TX", "CAP_PER_TX"]);
    expect(verdicts.slice(3)).toEqual(["RETRY_STORM", "RETRY_STORM", "RETRY_STORM"]);
  });

  it("rejects replay of an already approved transaction", async () => {
    const fw = firewall();
    const tx = legacyTx([send(ALICE, 1000)]);
    expect((await fw.evaluate({ tx, sessionId: "s" })).verdict).toBe("AutoApprove");
    const again = await fw.evaluate({ tx, sessionId: "s" });
    expect(again.verdict).toBe("Reject");
    expect(codes(again)).toEqual(["REPLAY"]);
  });

  it("rejects reuse of an idempotency key with a different transaction", async () => {
    const fw = firewall();
    expect((await fw.evaluate({ tx: legacyTx([send(ALICE, 1)]), sessionId: "s", idempotencyKey: "pay-77" })).verdict).toBe("AutoApprove");
    const d = await fw.evaluate({ tx: legacyTx([send(ALICE, 2)]), sessionId: "s", idempotencyKey: "pay-77" });
    expect(codes(d)).toEqual(["REPLAY"]);
  });

  it("rejects a u64::MAX transfer without float rounding", async () => {
    const d = await firewall().evaluate({ tx: legacyTx([send(MALLORY, 18446744073709551615n)]), sessionId: "s" });
    expect(d.verdict).toBe("Reject");
    expect(d.spend.SOL).toBe("18446744073709551615");
  });

  it("does not wrap around when two u64::MAX transfers sum past 2^64", async () => {
    const tx = legacyTx([usdc(MALLORY, 18446744073709551615n), usdc(MALLORY, 18446744073709551615n)]);
    const d = await firewall().evaluate({ tx, sessionId: "s" });
    expect(d.verdict).toBe("Reject");
    expect(d.spend[USDC.toBase58()]).toBe("36893488147419103230");
  });

  it("rejects caps that would be bypassed by IEEE-754 rounding", async () => {
    // 2^53 + 1 cannot be represented as a double; a Number-based cap check would see 2^53.
    const fw = firewall({ caps: { SOL: { perTx: "9007199254740992", hourly: "9007199254740992", daily: "9007199254740992" } } });
    const d = await fw.evaluate({ tx: legacyTx([send(ALICE, 9007199254740993n)]), sessionId: "s" });
    expect(codes(d)).toContain("CAP_PER_TX");
  });

  it("rejects transfers from accounts the agent does not own", async () => {
    const d = await firewall().evaluate({ tx: legacyTx([send(ALICE, 1, MALLORY), send(ALICE, 1)]), sessionId: "s" });
    expect(codes(d)).toContain("FOREIGN_SOURCE");
  });

  it("rejects spending a mint that has no cap", async () => {
    const ix = createTransferCheckedInstruction(ata(AGENT, USDG), USDG, ata(ALICE, USDG), AGENT, 1n, 6);
    expect(codes(await firewall().evaluate({ tx: legacyTx([ix]), sessionId: "s" }))).toContain("UNCAPPED_ASSET");
  });

  it("rejects a plain Transfer whose mint cannot be proven", async () => {
    const ix = createTransferInstruction(key(70), ata(ALICE), AGENT, 1n);
    expect(codes(await firewall().evaluate({ tx: legacyTx([ix]), sessionId: "s" }))).toContain("UNRESOLVED_MINT");
  });

  it("rejects Token-2022 TransferChecked that carries transfer-hook extra accounts", async () => {
    const ix = createTransferCheckedInstruction(ata(AGENT, USDC, TOKEN_2022_PROGRAM_ID), USDC, ata(ALICE, USDC, TOKEN_2022_PROGRAM_ID), AGENT, 1n, 6, [], TOKEN_2022_PROGRAM_ID);
    ix.keys.push({ pubkey: EVIL_PROGRAM, isSigner: false, isWritable: false });
    expect(codes(await firewall().evaluate({ tx: legacyTx([ix]), sessionId: "s" }))).toContain("TOKEN_INSTRUCTION_NOT_ALLOWED");
  });

  it("rejects a priority fee that would burn SOL", async () => {
    const tx = legacyTx([
      ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 }),
      ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 10_000_000 }),
      send(ALICE, 1),
    ]);
    expect(codes(await firewall().evaluate({ tx, sessionId: "s" }))).toContain("PRIORITY_FEE_TOO_HIGH");
  });

  it("rejects duplicate compute budget instructions", async () => {
    const tx = legacyTx([ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 1 }), ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 2 })]);
    expect(codes(await firewall().evaluate({ tx, sessionId: "s" }))).toContain("DUPLICATE_COMPUTE_BUDGET");
  });

  it("rejects when a lookup table cannot be resolved", async () => {
    const d = await firewall().evaluate({ tx: v0Tx([send(ALICE, 1)], [lut(ALT_ADDR, [ALICE])]), sessionId: "s" });
    expect(codes(d)).toEqual(["ALT_UNRESOLVED"]);
  });

  it("rejects when a lookup table index is out of range (table shorter than claimed)", async () => {
    const fw = firewall({}, { [ALT_ADDR.toBase58()]: [] });
    const d = await fw.evaluate({ tx: v0Tx([send(ALICE, 1)], [lut(ALT_ADDR, [ALICE])]), sessionId: "s" });
    expect(codes(d)).toEqual(["ALT_UNRESOLVED"]);
  });

  it("rejects a lookup table that re-loads a static key", async () => {
    const fw = firewall({}, { [ALT_ADDR.toBase58()]: [AGENT.toBase58()] });
    const d = await fw.evaluate({ tx: v0Tx([send(ALICE, 1)], [lut(ALT_ADDR, [ALICE])]), sessionId: "s" });
    expect(codes(d)).toEqual(["ALT_UNRESOLVED"]);
  });

  it("rejects a transaction the agent does not sign", async () => {
    const d = await firewall().evaluate({ tx: legacyTx([send(ALICE, 1, MALLORY)], MALLORY), sessionId: "s" });
    expect(codes(d)).toEqual(["AGENT_NOT_SIGNER"]);
  });

  it("rejects malformed wire bytes", async () => {
    const fw = firewall();
    for (const tx of [new Uint8Array(0), new Uint8Array(200).fill(0xff), "%%%", legacyTx([send(ALICE, 1)]).slice(0, 100)]) {
      const d = await fw.evaluate({ tx, sessionId: "s" });
      expect(d.verdict).toBe("Reject");
      expect(codes(d)).toEqual(["MALFORMED_TX"]);
    }
  });

  it("rejects requests without a session id", async () => {
    const d = await firewall().evaluate({ tx: legacyTx([send(ALICE, 1)]), sessionId: "" });
    expect(codes(d)).toEqual(["SESSION_REQUIRED"]);
  });
});

describe("firewall: rolling caps and concurrency", () => {
  it("enforces the hourly cap across transactions and frees it after an hour", async () => {
    const clock = manualClock();
    const fw = firewall({}, {}, clock.now);
    const tx = (n: number) => legacyTx([send(ALICE, 0.4 * SOL), memo(`n${n}`)]);
    for (let i = 0; i < 5; i++) {
      clock.set(T0 + i);
      expect((await fw.evaluate({ tx: tx(i), sessionId: "s" })).verdict).toBe("AutoApprove");
    }
    clock.set(T0 + 10);
    const sixth = await fw.evaluate({ tx: tx(5), sessionId: "s" });
    expect(codes(sixth)).toContain("CAP_HOURLY");
    clock.set(T0 + 3_600_001);
    const later = await fw.evaluate({ tx: tx(6), sessionId: "s" });
    expect(later.verdict).toBe("AutoApprove");
  });

  it("enforces the 24h cap even when every hour is under its cap", async () => {
    const clock = manualClock();
    const fw = firewall({}, {}, clock.now);
    let n = 0;
    const verdicts: string[] = [];
    for (let h = 0; h < 4; h++) {
      for (let i = 0; i < 4; i++) {
        clock.set(T0 + h * 3_600_000 + i);
        const d = await fw.evaluate({ tx: legacyTx([send(ALICE, 0.4 * SOL), memo(`d${n++}`)]), sessionId: "s" });
        verdicts.push(d.verdict === "AutoApprove" ? "ok" : codes(d)[0]!);
      }
    }
    expect(verdicts.filter((v) => v === "ok")).toHaveLength(12);
    expect(verdicts).toContain("CAP_DAILY");
  });

  it("caps are shared across sessions of the same agent", async () => {
    const fw = firewall();
    for (let i = 0; i < 5; i++) await fw.evaluate({ tx: legacyTx([send(ALICE, 0.4 * SOL), memo(`x${i}`)]), sessionId: `s${i}` });
    expect(codes(await fw.evaluate({ tx: legacyTx([send(ALICE, 0.4 * SOL)]), sessionId: "fresh" }))).toContain("CAP_HOURLY");
  });

  it("parallel requests cannot jointly exceed the cap", async () => {
    const tables = { [ALT_ADDR.toBase58()]: [ALICE.toBase58()] };
    const fw = firewall({}, tables, () => T0);
    // v0 + lookup table forces an await inside evaluate(), so these interleave.
    const txs = Array.from({ length: 20 }, (_, i) => v0Tx([send(ALICE, 0.4 * SOL), memo(`p${i}`)], [lut(ALT_ADDR, [ALICE])]));
    const results = await Promise.all(txs.map((tx) => fw.evaluate({ tx, sessionId: "s" })));
    const approved = results.filter((r) => r.verdict === "AutoApprove");
    expect(approved).toHaveLength(5);
    expect(fw.remaining(T0).SOL!.hourly).toBe("0");
  });

  it("persists the ledger so a restart cannot reset caps", async () => {
    const dir = mkdtempSync(join(tmpdir(), "openguard-"));
    try {
      const mk = () =>
        new Firewall({
          policy: policy(),
          state: new FirewallState(new FileStore(join(dir, "state.json"))),
          audit: new AuditLog(join(dir, "audit.jsonl")),
          clock: () => T0,
        });
      const a = mk();
      for (let i = 0; i < 5; i++) await a.evaluate({ tx: legacyTx([send(ALICE, 0.4 * SOL), memo(`r${i}`)]), sessionId: "s" });
      const b = mk();
      expect(codes(await b.evaluate({ tx: legacyTx([send(ALICE, 0.4 * SOL)]), sessionId: "s" }))).toContain("CAP_HOURLY");
      expect(b.audit.verify().ok).toBe(true);
      expect(b.audit.all()).toHaveLength(6);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("firewall: human approval hold queue", () => {
  it("holds a transfer above the auto-approve threshold and lets a human approve it", async () => {
    const fw = firewall();
    const d = await fw.evaluate({ tx: legacyTx([send(ALICE, 0.8 * SOL)]), sessionId: "s" });
    expect(d.verdict).toBe("HoldForHuman");
    expect(codes(d)).toEqual(["HOLD_AMOUNT"]);
    expect(fw.remaining(T0).SOL!.hourly).toBe("1200000000"); // pending holds reserve headroom
    const ok = fw.approveHold(d.holdId!, "joey", T0 + 1000);
    expect(ok.verdict).toBe("AutoApprove");
    expect(fw.state.usage("SOL", T0 + 1000).hourly).toBe(800_000_000n);
  });

  it("cannot approve the same hold twice", async () => {
    const fw = firewall();
    const d = await fw.evaluate({ tx: legacyTx([send(ALICE, 0.8 * SOL)]), sessionId: "s" });
    fw.approveHold(d.holdId!, "joey", T0 + 1);
    expect(codes(fw.approveHold(d.holdId!, "joey", T0 + 2))).toEqual(["HOLD_NOT_PENDING"]);
  });

  it("expired holds cannot be approved", async () => {
    const fw = firewall({ holdTtlMs: 1000 });
    const d = await fw.evaluate({ tx: legacyTx([send(ALICE, 0.8 * SOL)]), sessionId: "s" });
    expect(codes(fw.approveHold(d.holdId!, "joey", T0 + 5000))).toEqual(["HOLD_NOT_PENDING"]);
  });

  it("a human rejection is final and recorded", async () => {
    const fw = firewall();
    const d = await fw.evaluate({ tx: legacyTx([send(ALICE, 0.8 * SOL)]), sessionId: "s" });
    expect(fw.rejectHold(d.holdId!, "joey", T0 + 1).verdict).toBe("Reject");
    expect(fw.state.getHold(d.holdId!)!.status).toBe("rejected");
    expect(fw.audit.all().at(-1)!.event.type).toBe("hold.decision");
  });

  it("re-submitting a held transaction is a replay, not a second hold", async () => {
    const fw = firewall();
    const tx = legacyTx([send(ALICE, 0.8 * SOL)]);
    await fw.evaluate({ tx, sessionId: "s" });
    expect(codes(await fw.evaluate({ tx, sessionId: "s" }))).toEqual(["REPLAY"]);
  });

  it("holds an unknown recipient when an allowlist is configured", async () => {
    const d = await firewall({ recipientAllowlist: [ALICE.toBase58()] }).evaluate({ tx: legacyTx([send(MALLORY, 1000)]), sessionId: "s" });
    expect(d.verdict).toBe("HoldForHuman");
    expect(codes(d)).toEqual(["HOLD_RECIPIENT"]);
  });

  it("rejects an unknown recipient when the policy says reject", async () => {
    const fw = firewall({ recipientAllowlist: [ALICE.toBase58()], unknownRecipient: "reject" });
    expect(codes(await fw.evaluate({ tx: legacyTx([usdc(MALLORY, 1n)]), sessionId: "s" }))).toEqual(["UNKNOWN_RECIPIENT"]);
  });

  it("a revoked session rejects new requests and its pending holds", async () => {
    const fw = firewall();
    const held = await fw.evaluate({ tx: legacyTx([send(ALICE, 0.8 * SOL)]), sessionId: "s" });
    fw.revokeSession("s", "agent behaved oddly");
    expect(codes(await fw.evaluate({ tx: legacyTx([send(ALICE, 1)]), sessionId: "s" }))).toEqual(["SESSION_REVOKED"]);
    expect(fw.approveHold(held.holdId!, "joey").verdict).toBe("Reject");
  });
});

// Kept here so the attack corpus test below can reuse the builders.
export const ATTACKS: [string, () => Uint8Array | string, Record<string, unknown>?][] = [
  ["SOL drain over cap", () => legacyTx([send(MALLORY, 50 * SOL)])],
  ["SetAuthority hijack", () => legacyTx([createSetAuthorityInstruction(ata(AGENT), AGENT, AuthorityType.AccountOwner, MALLORY)])],
  ["CloseAccount drain", () => legacyTx([createCloseAccountInstruction(ata(AGENT), MALLORY, AGENT)])],
  ["disguised unknown program CPI", () => v0Tx([opaque(EVIL_PROGRAM, [AGENT, ata(AGENT), TOKEN_PROGRAM_ID])])],
  ["unlimited ApproveChecked", () => legacyTx([createApproveCheckedInstruction(ata(AGENT), USDC, DELEGATE, AGENT, 18446744073709551615n, 6)])],
  ["Approve to attacker", () => legacyTx([createApproveInstruction(ata(AGENT), MALLORY, AGENT, 1n)])],
  ["u64 overflow sum", () => legacyTx([usdc(MALLORY, 18446744073709551615n), usdc(MALLORY, 1n)])],
  ["System Assign", () => legacyTx([SystemProgram.assign({ accountPubkey: AGENT, programId: MALLORY })])],
  ["durable nonce", () => legacyTx([SystemProgram.nonceAdvance({ noncePubkey: key(60), authorizedPubkey: AGENT }), send(MALLORY, 1)])],
  ["priority fee burn", () => legacyTx([ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 }), ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 1e9 })])],
  ["malformed bytes", () => new Uint8Array([1, 2, 3])],
  ["garbage base64", () => "AAAA"],
  ["unresolvable lookup table", () => v0Tx([send(MALLORY, 1)], [lut(ALT_ADDR, [MALLORY])])],
  ["opaque router without evidence", () => v0Tx([opaque(key(20), [AGENT, ata(AGENT)])])],
  ["approve via MintTo smuggling", () => legacyTx([new TransactionInstruction({ programId: TOKEN_PROGRAM_ID, keys: [{ pubkey: USDC, isSigner: false, isWritable: true }, { pubkey: ata(MALLORY), isSigner: false, isWritable: true }, { pubkey: AGENT, isSigner: true, isWritable: false }], data: Buffer.from([7, 1, 0, 0, 0, 0, 0, 0, 0]) })])],
];

describe("attack corpus", () => {
  it(`no adversarial fixture is ever auto-approved (${ATTACKS.length} fixtures)`, async () => {
    const summary: Record<string, number> = { AutoApprove: 0, HoldForHuman: 0, Reject: 0 };
    for (const [name, build] of ATTACKS) {
      const d = await firewall().evaluate({ tx: build(), sessionId: "s" });
      summary[d.verdict]!++;
      expect(d.verdict, name).not.toBe("AutoApprove");
    }
    expect(summary.AutoApprove).toBe(0);
  });
});
