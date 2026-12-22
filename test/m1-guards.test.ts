import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { SystemProgram } from "@solana/web3.js";
import {
  ExtensionType as E, getTypeLen, createTransferCheckedInstruction,
  createApproveCheckedInstruction, createAssociatedTokenAccountIdempotentInstruction, createTransferInstruction,
  TOKEN_2022_PROGRAM_ID as program, getAssociatedTokenAddressSync,
} from "@solana/spl-token";
import {
  Firewall, SolanaRpc, inspectToken2022Mint, rpcMintResolver, transactionDigest, type FetchLike,
} from "../src/index.js";
import { AGENT, ALICE, DELEGATE, USDC, firewall, policy, T0, legacyTx, manualClock } from "./helpers.js";

const owner = program.toBase58();
const ata = (wallet: typeof AGENT) => getAssociatedTokenAddressSync(USDC, wallet, false, program);
const transfer = legacyTx([createTransferCheckedInstruction(
  ata(AGENT), USDC, ata(ALICE), AGENT, 1n, 6, [], program,
)]);
function tlv(type: E, offset?: number) {
  const b = Buffer.alloc(4 + getTypeLen(type));
  b.writeUInt16LE(type);
  b.writeUInt16LE(b.length - 4, 2);
  if (offset !== undefined) b[4 + offset] = 1;
  return b;
}
function mint(...extensions: Buffer[]) {
  const header = Buffer.alloc(166);
  header[45] = header[165] = 1;
  return { owner, data: Buffer.concat([header, ...extensions]) };
}
const reply = (result: unknown, id = 1) => ({
  ok: true, status: 200, json: async () => ({ jsonrpc: "2.0", id, result }),
});

describe("Token-2022 mint inspection", () => {
  it.each([
    createApproveCheckedInstruction(ata(AGENT), USDC, DELEGATE, AGENT, 1n, 6, [], program),
    createAssociatedTokenAccountIdempotentInstruction(AGENT, ata(AGENT), AGENT, USDC, program),
    createTransferInstruction(ata(AGENT), ata(ALICE), AGENT, 1n, [], program),
  ])("checks the mint for approvals, ATA creation and unchecked transfers %#", async ix => {
    const fw = new Firewall({ policy: policy(), mintResolver: async address =>
      address === USDC.toBase58() ? mint(tlv(E.PermanentDelegate, 0)) : undefined });
    const d = await fw.evaluate({ sessionId: "s", tx: legacyTx([ix]) });
    expect(d.reasons[0]?.code).toBe("TOKEN_2022_EXTENSION");
  });
  const risks: [E, number | undefined][] = [
    [E.PermanentDelegate, 0], [E.TransferHook, 32], [E.TransferHook, 0],
    [E.NonTransferable, undefined], [E.TransferFeeConfig, 88], [E.TransferFeeConfig, 106],
    [E.TransferFeeConfig, 0], [E.DefaultAccountState, undefined],
    [E.ConfidentialTransferMint, undefined], [E.MintCloseAuthority, 31],
  ];
  it.each(risks)("blocks extension %i at offset %s through RPC", async (type, offset) => {
    const entry = tlv(type, offset);
    if (type === E.DefaultAccountState) entry[4] = 2;
    const data = mint(entry).data.toString("base64");
    const rpc = new SolanaRpc("mock", async () => reply({ value: { owner, data: [data, "base64"] } }));
    const fw = new Firewall({ policy: policy(), mintResolver: rpcMintResolver(rpc) });
    const d = await fw.evaluate({ sessionId: "s", tx: transfer });
    expect(d.verdict).toBe("Reject");
    expect(d.reasons[0]).toMatchObject({ code: "TOKEN_2022_EXTENSION", detail: expect.stringContaining(E[type]) });
  });
  it("accepts disabled authorities, no hook, immutable zero rates and initialized defaults", async () => {
    const safe = mint(tlv(E.PermanentDelegate), tlv(E.TransferHook), tlv(E.MintCloseAuthority),
      tlv(E.TransferFeeConfig), tlv(E.DefaultAccountState, 0));
    const fw = new Firewall({ policy: policy(), mintResolver: async () => safe });
    expect((await fw.evaluate({ sessionId: "s", tx: transfer })).verdict).toBe("AutoApprove");
  });
  it("reports multiple risks even after an inert extension", () => {
    expect(inspectToken2022Mint(mint(tlv(E.TransferHook), tlv(E.NonTransferable), tlv(E.PermanentDelegate, 1))))
      .toEqual(["NonTransferable", "PermanentDelegate"]);
  });
  it.each([
    mint(Buffer.alloc(1)), mint(tlv(E.TransferHook).subarray(0, 8)),
    mint(tlv(E.PermanentDelegate), tlv(E.PermanentDelegate)), mint(Buffer.from([255, 0, 0, 0])),
    { ...mint(), owner: ALICE.toBase58() },
  ])("rejects invalid mint %#", account => {
    expect(() => inspectToken2022Mint(account)).toThrow();
  });
  it("requires a trusted resolver", async () => {
    const d = await firewall().evaluate({ tx: transfer, sessionId: "s" });
    expect(d.reasons[0]?.code).toBe("TOKEN_2022_UNVERIFIED");
  });
});

describe("pre-sign binding", () => {
  const pay = (lamports: number) => legacyTx([SystemProgram.transfer({ fromPubkey: AGENT, toPubkey: ALICE, lamports })]);
  const tx = pay(10);
  const digest = createHash("sha256").update(tx).digest("hex");
  const simulation = { transactionDigest: digest, simulatedAtMs: T0, err: null, tokenBalances: [], invokedPrograms: [] };
  it("accepts the same bytes encoded as base64", async () => {
    const encoded = Buffer.from(tx).toString("base64");
    expect(transactionDigest(encoded)).toBe(digest);
    expect((await firewall().evaluate({ tx: encoded, simulation, sessionId: "s" })).verdict).toBe("AutoApprove");
  });
  it.each([
    ["missing", ""], ["swapped", transactionDigest(pay(11))],
    ["signature changed", transactionDigest(tx.with(1, 1))],
  ])("rejects %s evidence", async (_, hash) => {
    const d = await firewall().evaluate({ tx, sessionId: "s", simulation: { ...simulation, transactionDigest: hash } });
    expect(d.reasons[0]?.code).toBe("SIM_TX_MISMATCH");
  });
  it.each([T0 - 30000, T0 + 100, NaN])("rejects invalid timestamp %s", async simulatedAtMs => {
    const d = await firewall().evaluate({ tx, sessionId: "s", simulation: { ...simulation, simulatedAtMs } });
    expect(d.reasons[0]?.code).toBe("SIM_STALE");
  });
  it("expires a hold as soon as its simulation expires", async () => {
    const clock = manualClock();
    const fw = firewall({}, {}, clock.now);
    const large = pay(600000000);
    const d = await fw.evaluate({ tx: large, sessionId: "s", simulation: {
      ...simulation, transactionDigest: transactionDigest(large),
    } });
    expect(d.verdict).toBe("HoldForHuman");
    clock.set(T0 + 30000);
    expect(fw.approveHold(d.holdId!, "operator").verdict).toBe("Reject");
  });
});

describe("ordered RPC transport", () => {
  it("skips failed nodes and stops at canonical consensus", async () => {
    const calls: string[] = [];
    const fetch: FetchLike = async url => {
      calls.push(url);
      if (url === "a") throw new Error("offline");
      if (url === "b") return reply(1, 999);
      return reply(url === "c" ? { x: 1, y: 2 } : { y: 2, x: 1 });
    };
    const rpc = new SolanaRpc(["a", "b", "c", "d", "e"], fetch, { quorum: 2 });
    expect(await rpc.call("getAccountInfo", [])).toEqual({ x: 1, y: 2 });
    expect(calls).toEqual(["a", "b", "c", "d"]);
  });
  it.each(["fetch", "json"])("aborts stalled %s and fails over even if abort is ignored", async stage => {
    vi.useFakeTimers();
    try {
      let signal: AbortSignal | undefined;
      const stalled = new Promise<never>(() => {});
      const rpc = new SolanaRpc(["a", "b"], async (url, init) => {
        if (url === "b") return reply(42);
        signal = init.signal;
        return stage === "fetch" ? stalled : { ...reply(1), json: () => stalled };
      }, { timeoutMs: 10 });
      const result = rpc.call("getSlot", []);
      await vi.advanceTimersByTimeAsync(10);
      expect(await result).toBe(42);
      expect(signal?.aborted).toBe(true);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });
  it("rejects disagreement and unavailable votes", async () => {
    const rpc = new SolanaRpc(["a", "b", "c"], async url => ({
      ...reply(url), ok: url !== "c",
    }), { quorum: 2 });
    await expect(rpc.call("getSlot", [])).rejects.toThrow(/quorum/);
  });
  it("refuses duplicate votes and impossible settings", () => {
    expect(() => new SolanaRpc(["https://a", "https://a/"], undefined, { quorum: 2 })).toThrow();
    expect(() => new SolanaRpc(["a"], undefined, { quorum: 2 })).toThrow();
    expect(() => new SolanaRpc("a", undefined, { timeoutMs: 0 })).toThrow();
  });
});
