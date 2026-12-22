import { describe, expect, it } from "vitest";
import { SystemProgram } from "@solana/web3.js";
import { TOKEN_PROGRAM_ID, createTransferCheckedInstruction, getAssociatedTokenAddressSync } from "@solana/spl-token";
import { T0 } from "./helpers.js";
import { transactionDigest } from "../src/simulation.js";
import { collectSimulationEvidence, RpcLookupResolver, SolanaRpc, type FetchLike, type SimulationEvidence } from "../src/simulation.js";
import { parseLookupTableAccount, resolveAccounts } from "../src/alt.js";
import { decodeTransaction } from "../src/wire.js";
import { decodePubkey } from "../src/base58.js";
import { AGENT, ALICE, ALT_ADDR, EVIL_PROGRAM, MALLORY, ROUTER, USDC, firewall, legacyTx, opaque, v0Tx } from "./helpers.js";

const ata = (o: typeof AGENT) => getAssociatedTokenAddressSync(USDC, o, false, TOKEN_PROGRAM_ID);
const routerTx = v0Tx([opaque(ROUTER, [AGENT, ata(AGENT)])]);
const usdcTx = (amount: bigint) => legacyTx([createTransferCheckedInstruction(ata(AGENT), USDC, ata(ALICE), AGENT, amount, 6)]);
const codes = (d: { reasons: { code: string }[] }) => d.reasons.map((r) => r.code);

function evidence(over: Partial<SimulationEvidence> = {}, usdcPre = "100000000", usdcPost = "99000000"): SimulationEvidence {
  return {
    transactionDigest: transactionDigest(usdcTx(1_000_000n)), simulatedAtMs: T0,
    err: null,
    lamports: { pre: "5000000000", post: "4999995000" },
    tokenBalances: [{ account: ata(AGENT).toBase58(), mint: USDC.toBase58(), owner: AGENT.toBase58(), pre: usdcPre, post: usdcPost }],
    invokedPrograms: [],
    ...over,
  };
}

describe("simulation balance-delta guard", () => {
  it("accepts simulation that matches the decoded transfer", async () => {
    const d = await firewall().evaluate({ tx: usdcTx(1_000_000n), sessionId: "s", simulation: evidence() });
    expect(d.verdict).toBe("AutoApprove");
  });

  it("rejects a hidden outflow (for example a Token-2022 hook or fee) larger than the decoded amount", async () => {
    const d = await firewall().evaluate({ tx: usdcTx(1_000_000n), sessionId: "s", simulation: evidence({}, "100000000", "90000000") });
    expect(codes(d)).toEqual(["SIM_HIDDEN_OUTFLOW"]);
  });

  it("rejects hidden SOL outflow beyond fees", async () => {
    const tx = legacyTx([SystemProgram.transfer({ fromPubkey: AGENT, toPubkey: ALICE, lamports: 1000 })]);
    const sim = evidence({ transactionDigest: transactionDigest(tx), lamports: { pre: "5000000000", post: "4000000000" }, tokenBalances: [] });
    expect(codes(await firewall().evaluate({ tx, sessionId: "s", simulation: sim }))).toEqual(["SIM_HIDDEN_OUTFLOW"]);
  });

  it("rejects a CPI into a program outside the allowlist", async () => {
    const sim = evidence({ invokedPrograms: [EVIL_PROGRAM.toBase58()] });
    expect(codes(await firewall().evaluate({ tx: usdcTx(1_000_000n), sessionId: "s", simulation: sim }))).toEqual(["CPI_UNLISTED_PROGRAM"]);
  });

  it("rejects a failed simulation", async () => {
    const sim = evidence({ err: { InstructionError: [0, "Custom"] } });
    expect(codes(await firewall().evaluate({ tx: usdcTx(1_000_000n), sessionId: "s", simulation: sim }))).toEqual(["SIM_FAILED"]);
  });

  it("rejects an owner change on an agent token account", async () => {
    const sim = evidence();
    sim.tokenBalances[0]!.postOwner = MALLORY.toBase58();
    expect(codes(await firewall().evaluate({ tx: usdcTx(1_000_000n), sessionId: "s", simulation: sim }))).toEqual(["SIM_AUTHORITY_CHANGE"]);
  });

  it("rejects malformed evidence", async () => {
    const sim = { err: null, tokenBalances: "nope" } as unknown as SimulationEvidence;
    expect(codes(await firewall().evaluate({ tx: usdcTx(1n), sessionId: "s", simulation: sim }))).toEqual(["SIM_MALFORMED"]);
  });

  it("rejects an opt-in opaque program when no simulation is given (THREAT_MODEL: simulation AND a human)", async () => {
    const d = await firewall().evaluate({ tx: routerTx, sessionId: "s" });
    expect(d.verdict).toBe("Reject");
    expect(codes(d)).toEqual(["OPAQUE_REQUIRES_SIMULATION"]);
  });

  it("holds an opaque program whose simulation shows funds leaving, and counts them against caps", async () => {
    const d = await firewall().evaluate({ tx: routerTx, sessionId: "s", simulation: { ...evidence(), transactionDigest: transactionDigest(routerTx) } });
    expect(d.verdict).toBe("HoldForHuman");
    expect(d.spend[USDC.toBase58()]).toBe("1000000");
  });

  it("rejects an opaque program whose simulated outflow breaks the cap", async () => {
    const sim = evidence({}, "1000000000", "0");
    expect(codes(await firewall().evaluate({ tx: routerTx, sessionId: "s", simulation: { ...sim, transactionDigest: transactionDigest(routerTx) } }))).toContain("CAP_PER_TX");
  });

  it("still holds an opaque program when simulation shows zero balance change (state-only CPI)", async () => {
    // A zero-delta simulation can hide a protocol-level delegate or withdraw-authority change.
    const sim = evidence({ invokedPrograms: [TOKEN_PROGRAM_ID.toBase58()], lamports: { pre: "5000000000", post: "5000000000" } }, "5", "5");
    const d = await firewall().evaluate({ tx: routerTx, sessionId: "s", simulation: { ...sim, transactionDigest: transactionDigest(routerTx) } });
    expect(d.verdict).toBe("HoldForHuman");
    expect(codes(d)).toEqual(["HOLD_OPAQUE_PROGRAM"]);
    expect(d.spend).toEqual({});
  });
});

describe("RPC helpers (mocked transport)", () => {
  const snapshot = (lamports: number, post: unknown[] | null, err: unknown = null) => {
    const rpc = new SolanaRpc("mock", async (_, init) => ({
      ok: true, status: 200,
      json: async () => ({ jsonrpc: "2.0", id: JSON.parse(init.body).id, result: { value: JSON.parse(init.body).method === "getMultipleAccounts"
        ? [{ lamports }] : { err, accounts: post } } }),
    }));
    return collectSimulationEvidence(rpc, Buffer.from(usdcTx(1n)).toString("base64"), AGENT.toBase58(), []);
  };

  it("counts a closed agent account as zero post-balance", async () => {
    expect(await snapshot(9000, [null])).toMatchObject({ lamports: { pre: "9000", post: "0" } });
  });

  it("refuses incomplete successful simulations", async () => {
    await expect(snapshot(1, [])).rejects.toThrow(/incomplete/);
    await expect(snapshot(1, null)).rejects.toThrow(/incomplete/);
  });

  it("preserves an RPC simulation failure without account data", async () => {
    expect(await snapshot(1, null, "failed")).toMatchObject({ err: "failed" });
  });

  it("refuses rounded RPC balances", async () => {
    await expect(snapshot(Number.MAX_SAFE_INTEGER + 1, [null])).rejects.toThrow(/imprecise/);
  });
  function tokenAccountData(mint: typeof AGENT, owner: typeof AGENT, amount: bigint): string {
    const b = Buffer.alloc(165);
    b.set(decodePubkey(mint.toBase58()), 0);
    b.set(decodePubkey(owner.toBase58()), 32);
    b.writeBigUInt64LE(amount, 64);
    return b.toString("base64");
  }

  it("builds SimulationEvidence from getMultipleAccounts + simulateTransaction", async () => {
    const tx = usdcTx(1_000_000n);
    const decoded = decodeTransaction(tx);
    const accounts = await resolveAccounts(decoded.message, undefined);
    const tokenProgramIndex = accounts.findIndex((a) => a.address === TOKEN_PROGRAM_ID.toBase58());
    const calls: string[] = [];
    const fetchImpl: FetchLike = async (_url, init) => {
      const body = JSON.parse(init.body) as { method: string; params: [unknown, { accounts?: { addresses: string[] } }] };
      calls.push(body.method);
      const acct = (addr: string, pre: boolean) => {
        if (addr === AGENT.toBase58()) return { lamports: pre ? 2_000_000 : 1_995_000, owner: "11111111111111111111111111111111", data: ["", "base64"] };
        if (addr === ata(AGENT).toBase58()) return { lamports: 2_039_280, owner: TOKEN_PROGRAM_ID.toBase58(), data: [tokenAccountData(USDC, AGENT, pre ? 5_000_000n : 4_000_000n), "base64"] };
        return null;
      };
      const result =
        body.method === "getMultipleAccounts"
          ? { value: (body.params[0] as string[]).map((a) => acct(a, true)) }
          : { value: { err: null, accounts: body.params[1].accounts!.addresses.map((a) => acct(a, false)), innerInstructions: [{ instructions: [{ programIdIndex: tokenProgramIndex }] }] } };
      return { ok: true, status: 200, json: async () => ({ jsonrpc: "2.0", id: JSON.parse(init.body).id, result }) };
    };
    const ev = await collectSimulationEvidence(new SolanaRpc("http://rpc.invalid", fetchImpl), Buffer.from(tx).toString("base64"), AGENT.toBase58(), accounts);
    expect(calls).toEqual(["getMultipleAccounts", "simulateTransaction"]);
    expect(ev.lamports).toEqual({ pre: "2000000", post: "1995000" });
    expect(ev.tokenBalances).toEqual([
      { account: ata(AGENT).toBase58(), mint: USDC.toBase58(), owner: AGENT.toBase58(), postOwner: AGENT.toBase58(), pre: "5000000", post: "4000000" },
    ]);
    expect(ev.invokedPrograms).toEqual([TOKEN_PROGRAM_ID.toBase58()]);
    expect((await firewall({}, {}, Date.now).evaluate({ tx, sessionId: "s", simulation: ev })).verdict).toBe("AutoApprove");
  });

  it("parses lookup table accounts and refuses deactivated or foreign-owned ones", async () => {
    const data = Buffer.alloc(56 + 64);
    data.writeUInt32LE(1, 0);
    data.writeBigUInt64LE(18446744073709551615n, 4);
    data.set(decodePubkey(ALICE.toBase58()), 56);
    data.set(decodePubkey(MALLORY.toBase58()), 88);
    expect(parseLookupTableAccount(data).addresses).toEqual([ALICE.toBase58(), MALLORY.toBase58()]);

    const mk = (owner: string, deactivated: boolean): FetchLike => async (_, init) => {
      const d = Buffer.from(data);
      if (deactivated) d.writeBigUInt64LE(123n, 4);
      return { ok: true, status: 200, json: async () => ({ jsonrpc: "2.0", id: JSON.parse(init.body).id, result: { value: { owner, lamports: 1, data: [d.toString("base64"), "base64"] } } }) };
    };
    const good = new RpcLookupResolver(new SolanaRpc("x", mk("AddressLookupTab1e1111111111111111111111111", false)));
    expect((await good.resolve(ALT_ADDR.toBase58()))!.addresses).toHaveLength(2);
    const foreign = new RpcLookupResolver(new SolanaRpc("x", mk(EVIL_PROGRAM.toBase58(), false)));
    await expect(foreign.resolve(ALT_ADDR.toBase58())).rejects.toThrow(/not owned/);

    const deact = new RpcLookupResolver(new SolanaRpc("x", mk("AddressLookupTab1e1111111111111111111111111", true)));
    const msg = decodeTransaction(v0Tx([SystemProgram.transfer({ fromPubkey: AGENT, toPubkey: ALICE, lamports: 1 })], [
      (await import("./helpers.js")).lut(ALT_ADDR, [ALICE]),
    ])).message;
    await expect(resolveAccounts(msg, deact)).rejects.toThrow(/deactivated/);
  });

  it("surfaces RPC errors instead of guessing", async () => {
    const rpc = new SolanaRpc("x", async () => ({ ok: true, status: 200, json: async () => ({ jsonrpc: "2.0", id: 1, error: { message: "node is behind" } }) }));
    await expect(rpc.call("getSlot", [])).rejects.toThrow(/node is behind/);
  });
});
