import { describe, expect, it } from "vitest";
import { readFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ComputeBudgetProgram, SystemProgram, type TransactionInstruction } from "@solana/web3.js";
import {
  createTransferCheckedInstruction, createTransferInstruction, getAssociatedTokenAddressSync,
  TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID,
} from "@solana/spl-token";
import { AuditLog, Firewall, parsePolicy, parseTransactionInput, canonicalize } from "../src/index.js";
import {
  AGENT, ALICE, MALLORY, USDC, T0, firewall, intentSigner, legacyTx, makeIntent,
  manualClock, memo, signIntent, v0Tx,
} from "./helpers.js";

const pay = (lamports: number, toPubkey = ALICE) =>
  SystemProgram.transfer({ fromPubkey: AGENT, toPubkey, lamports });
const limit = ComputeBudgetProgram.setComputeUnitLimit({ units: 200_000 });
const price = (microLamports: number) => ComputeBudgetProgram.setComputeUnitPrice({ microLamports });
const safe: [string, TransactionInstruction[]][] = [
  ["one lamport", [pay(1)]],
  ["below hold", [pay(499_999_999)]],
  ["at hold threshold", [pay(500_000_000)]],
  ["sum at threshold", [pay(200_000_000), pay(300_000_000)]],
  ["memo", [memo("invoice 21")]],
  ["memo with payment", [memo("invoice 22"), pay(20)]],
  ["priority fee at cap", [limit, price(500_000), pay(1)]],
  ["fractional priority fee", [limit, price(1), pay(1)]],
];
for (const program of [TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID]) {
  const src = getAssociatedTokenAddressSync(USDC, AGENT, false, program);
  const dst = getAssociatedTokenAddressSync(USDC, ALICE, false, program);
  const checked = createTransferCheckedInstruction(src, USDC, dst, AGENT, 50_000_000n, 6, [], program);
  safe.push(
    [`plain ${program}`, [createTransferInstruction(src, dst, AGENT, 1n, [], program)]],
    [`checked ${program}`, [checked]],
    [`multi-asset ${program}`, [pay(1), checked]],
  );
}

for (const encode of [legacyTx, v0Tx]) {
  describe(encode.name, () => {
    const guard = () => new Firewall({
      policy: firewall({ recipientAllowlist: [ALICE.toBase58()], unknownRecipient: "reject" }).policy,
      mintResolver: async () => {
        const data = Buffer.alloc(82);
        data[45] = 1;
        return { owner: TOKEN_2022_PROGRAM_ID.toBase58(), data };
      },
    });
    it.each(safe)("allows %s", async (_, instructions) => {
      const d = await guard().evaluate({ tx: encode(instructions), sessionId: "safe" });
      expect(d).toMatchObject({ verdict: "AutoApprove", reasons: [] });
    });
    const blocked: [string, TransactionInstruction[]][] = [
      ["CAP_PER_TX", [pay(1_000_000_001)]],
      ["CAP_PER_TX", [pay(500_000_000), pay(500_000_001)]],
      ["PRIORITY_FEE_TOO_HIGH", [limit, price(500_001), pay(1)]],
      ["DUPLICATE_COMPUTE_BUDGET", [limit, limit, pay(1)]],
      ["DUPLICATE_COMPUTE_BUDGET", [price(1), price(2), pay(1)]],
      ["UNKNOWN_RECIPIENT", [pay(1), pay(1, MALLORY)]],
    ];
    it.each(blocked)("rejects %s (#%#)", async (code, instructions) => {
      const d = await guard().evaluate({ tx: encode(instructions), sessionId: "blocked" });
      expect(d.verdict).toBe("Reject");
      expect(d.reasons.map(r => r.code)).toContain(code);
    });
  });
}

it("checks the bundled offline transaction against the example policy", async () => {
  const policy = parsePolicy(JSON.parse(readFileSync("examples/policy.devnet.json", "utf8")));
  const tx = readFileSync("examples/tx.b64", "utf8").trim();
  expect(await new Firewall({ policy }).evaluate({ tx, sessionId: "demo" }))
    .toMatchObject({ verdict: "AutoApprove", spend: { SOL: "1000000" } });
});

it("expires a pending approval at the signed deadline", async () => {
  const signer = intentSigner();
  const clock = manualClock();
  const fw = firewall({ intentSigners: [signer.publicKey] }, {}, clock.now);
  const intent = signIntent(signer, makeIntent({ maxAmount: "600000000" }));
  const d = await fw.evaluate({ tx: legacyTx([pay(600_000_000)]), sessionId: "sess-1", intent });
  expect(d.verdict).toBe("HoldForHuman");
  clock.set(T0 + 60_000);
  expect(fw.approveHold(d.holdId!, "operator").verdict).toBe("Reject");
  expect(fw.state.getHold(d.holdId!)?.status).toBe("expired");
});

it("expires legacy signed holds that lack a saved deadline", async () => {
  const signer = intentSigner();
  const fw = firewall({ intentSigners: [signer.publicKey] });
  const intent = signIntent(signer, makeIntent({ maxAmount: "600000000" }));
  const d = await fw.evaluate({ tx: legacyTx([pay(600_000_000)]), sessionId: "sess-1", intent });
  delete fw.state.getHold(d.holdId!)!.intentExpiresAt;
  expect(fw.approveHold(d.holdId!, "operator").verdict).toBe("Reject");
  expect(fw.remaining().SOL!.hourly).toBe("2000000000");
});

it("keeps audit events independent of caller-owned objects", () => {
  const log = new AuditLog();
  const event = { spend: { SOL: "1" } };
  log.append(event);
  event.spend.SOL = "2";
  log.all()[0]!.event.extra = true;
  log.get(0)!.event.extra = true;
  expect(log.verify().ok).toBe(true);
});

it("keeps the original bytes and reserved spend when callers reuse objects", async () => {
  const fw = firewall();
  const tx = legacyTx([pay(600_000_000)]);
  const original = Buffer.from(tx).toString("base64");
  const pending = fw.evaluate({ tx, sessionId: "reuse" });
  tx.fill(0);
  const d = await pending;
  d.spend.SOL = "0";
  expect(fw.state.getHold(d.holdId!)).toMatchObject({ txBase64: original, spend: { SOL: "600000000" } });
  expect(fw.audit.verify().ok).toBe(true);
});

it("checks intent expiry again after resolving accounts", async () => {
  const signer = intentSigner();
  const clock = manualClock();
  const fw = firewall({ intentSigners: [signer.publicKey] }, {}, clock.now);
  const intent = signIntent(signer, makeIntent());
  const pending = fw.evaluate({ tx: legacyTx([pay(1)]), sessionId: "sess-1", intent });
  clock.set(T0 + 60_000);
  expect(await pending).toMatchObject({ verdict: "Reject", reasons: [{ code: "INTENT_EXPIRED" }] });
});

it("reports a null intent as a schema error", async () => {
  const d = await firewall().evaluate({ tx: legacyTx([pay(1)]), sessionId: "s", intent: null });
  expect(d.reasons[0]?.code).toBe("INTENT_SCHEMA");
});

it("rejects nonzero base64 padding bits", () => {
  const tx = readFileSync("examples/tx.b64", "utf8").trim();
  const alias = tx.replace(/A=$/, "B=");
  expect(Buffer.from(alias, "base64")).toEqual(Buffer.from(tx, "base64"));
  expect(() => parseTransactionInput(alias)).toThrow(/canonical/);
});

it("refuses sparse arrays in audit data", () => {
  expect(() => canonicalize(new Array(1))).toThrow();
});

it("can extend a valid JSONL file without a final newline", () => {
  const dir = mkdtempSync(join(tmpdir(), "openguard-audit-test-"));
  try {
    const file = join(dir, "events.jsonl");
    writeFileSync(file, JSON.stringify(new AuditLog().append({ type: "first" })));
    new AuditLog(file).append({ type: "next" });
    expect(new AuditLog(file).verify()).toMatchObject({ ok: true, length: 2 });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
