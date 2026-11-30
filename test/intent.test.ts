import { describe, expect, it } from "vitest";
import { SystemProgram } from "@solana/web3.js";
import { TOKEN_PROGRAM_ID, createTransferCheckedInstruction, getAssociatedTokenAddressSync } from "@solana/spl-token";
import { intentHash, IntentError, validateIntentShape, verifySignedIntent } from "../src/intent.js";
import { AGENT, ALICE, MALLORY, T0, USDC, firewall, intentSigner, manualClock, legacyTx, makeIntent, memo, signIntent } from "./helpers.js";

const orchestrator = intentSigner();
const stranger = intentSigner();
const fwWithIntents = () => firewall({ intentSigners: [orchestrator.publicKey] });
const pay = (lamports: number, to = ALICE) => legacyTx([SystemProgram.transfer({ fromPubkey: AGENT, toPubkey: to, lamports }), memo(`${lamports}`)]);
const codes = (d: { reasons: { code: string }[] }) => d.reasons.map((r) => r.code);

describe("OPENGUARD_SOL_INTENT_v1", () => {
  it("auto-approves a transaction that matches a valid signed intent", async () => {
    const d = await fwWithIntents().evaluate({ tx: pay(1000), sessionId: "sess-1", intent: signIntent(orchestrator, makeIntent()) });
    expect(d.verdict).toBe("AutoApprove");
    expect(d.intentHash).toBe(intentHash(makeIntent()));
  });

  it("binds SPL intents to the recipient's associated token account", async () => {
    const ata = (o: typeof AGENT) => getAssociatedTokenAddressSync(USDC, o, false, TOKEN_PROGRAM_ID);
    const tx = legacyTx([createTransferCheckedInstruction(ata(AGENT), USDC, ata(ALICE), AGENT, 2_000_000n, 6)]);
    const intent = signIntent(orchestrator, makeIntent({ asset: USDC.toBase58(), maxAmount: "2000000" }));
    expect((await fwWithIntents().evaluate({ tx, sessionId: "sess-1", intent })).verdict).toBe("AutoApprove");
  });

  it("requires an intent when signers are configured", async () => {
    expect(codes(await fwWithIntents().evaluate({ tx: pay(1000), sessionId: "sess-1" }))).toEqual(["INTENT_REQUIRED"]);
  });

  it("rejects a tampered intent (amount raised after signing)", async () => {
    const signed = signIntent(orchestrator, makeIntent());
    signed.intent = { ...signed.intent, maxAmount: "900000000" };
    expect(codes(await fwWithIntents().evaluate({ tx: pay(1000), sessionId: "sess-1", intent: signed }))).toEqual(["INTENT_SIGNATURE"]);
  });

  it("rejects an intent signed by an untrusted key", async () => {
    const d = await fwWithIntents().evaluate({ tx: pay(1000), sessionId: "sess-1", intent: signIntent(stranger, makeIntent()) });
    expect(codes(d)).toEqual(["INTENT_UNTRUSTED_SIGNER"]);
  });

  it("rejects expired and not-yet-valid intents", async () => {
    const intent = signIntent(orchestrator, makeIntent());
    const late = firewall({ intentSigners: [orchestrator.publicKey] }, {}, manualClock(T0 + 60_000).now);
    expect(codes(await late.evaluate({ tx: pay(1000), sessionId: "sess-1", intent }))).toEqual(["INTENT_EXPIRED"]);
    const early = firewall({ intentSigners: [orchestrator.publicKey] }, {}, manualClock(T0 - 5_000).now);
    expect(codes(await early.evaluate({ tx: pay(1001), sessionId: "sess-1", intent }))).toEqual(["INTENT_NOT_YET_VALID"]);
  });

  it("rejects intents whose lifetime exceeds policy", async () => {
    const intent = signIntent(orchestrator, makeIntent({ expiresAt: T0 + 24 * 3_600_000 }));
    expect(codes(await fwWithIntents().evaluate({ tx: pay(1000), sessionId: "sess-1", intent }))).toEqual(["INTENT_TTL_TOO_LONG"]);
  });

  it("rejects nonce replay with a fresh transaction", async () => {
    const fw = fwWithIntents();
    const intent = signIntent(orchestrator, makeIntent());
    expect((await fw.evaluate({ tx: pay(1000), sessionId: "sess-1", intent })).verdict).toBe("AutoApprove");
    expect(codes(await fw.evaluate({ tx: pay(2000), sessionId: "sess-1", intent }))).toEqual(["INTENT_NONCE_REPLAY"]);
    const next = signIntent(orchestrator, makeIntent({ nonce: "2" }));
    expect((await fw.evaluate({ tx: pay(3000), sessionId: "sess-1", intent: next })).verdict).toBe("AutoApprove");
  });

  it("rejects a transaction that pays someone other than the intent recipient", async () => {
    const d = await fwWithIntents().evaluate({ tx: pay(1000, MALLORY), sessionId: "sess-1", intent: signIntent(orchestrator, makeIntent()) });
    expect(codes(d)).toContain("INTENT_BINDING");
  });

  it("rejects a transaction that pays more than the intent allows", async () => {
    const d = await fwWithIntents().evaluate({ tx: pay(300_000_001), sessionId: "sess-1", intent: signIntent(orchestrator, makeIntent()) });
    expect(codes(d)).toContain("INTENT_BINDING");
  });

  it("rejects a transaction that moves a different asset than the intent", async () => {
    const intent = signIntent(orchestrator, makeIntent({ asset: USDC.toBase58() }));
    expect(codes(await fwWithIntents().evaluate({ tx: pay(1000), sessionId: "sess-1", intent }))).toContain("INTENT_BINDING");
  });

  it("rejects intents for another cluster, agent, or session", async () => {
    const fw = fwWithIntents();
    const cases: [Parameters<typeof makeIntent>[0], string][] = [
      [{ cluster: "mainnet-beta" }, "INTENT_CLUSTER"],
      [{ agent: MALLORY.toBase58() }, "INTENT_AGENT_MISMATCH"],
      [{ sessionId: "other" }, "INTENT_SESSION_MISMATCH"],
    ];
    for (const [i, [over, code]] of cases.entries()) {
      const d = await fw.evaluate({ tx: pay(1000 + i), sessionId: "sess-1", intent: signIntent(orchestrator, makeIntent(over)) });
      expect(codes(d)).toEqual([code]);
    }
  });

  it("rejects malformed intent schemas", () => {
    const bad = [
      { ...makeIntent(), extra: 1 },
      { ...makeIntent(), maxAmount: "1.5" },
      { ...makeIntent(), maxAmount: "18446744073709551616" },
      { ...makeIntent(), nonce: "-1" },
      { ...makeIntent(), kind: "bounded_swap" },
      { ...makeIntent(), recipient: "not-a-key" },
      { ...makeIntent(), expiresAt: T0 - 10_000 },
    ];
    for (const b of bad) expect(() => validateIntentShape(b)).toThrow(IntentError);
  });

  it("verifySignedIntent never accepts a signature of the wrong length", () => {
    const signed = { ...signIntent(orchestrator, makeIntent()), signature: "1111" };
    expect(() =>
      verifySignedIntent(signed, {
        trustedSigners: [orchestrator.publicKey],
        cluster: "devnet",
        agent: AGENT.toBase58(),
        sessionId: "sess-1",
        now: T0,
        maxTtlMs: 600_000,
        lastNonce: undefined,
      }),
    ).toThrow(/signature/);
  });
});
