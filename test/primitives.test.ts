import { describe, expect, it } from "vitest";
import { Keypair, PublicKey, SystemProgram, ComputeBudgetProgram } from "@solana/web3.js";
import {
  AuthorityType,
  TOKEN_2022_PROGRAM_ID,
  TOKEN_PROGRAM_ID,
  createApproveCheckedInstruction,
  createAssociatedTokenAccountIdempotentInstruction,
  createCloseAccountInstruction,
  createSetAuthorityInstruction,
  createTransferCheckedInstruction,
  createTransferInstruction,
  getAssociatedTokenAddressSync,
} from "@solana/spl-token";
import { associatedTokenAddress, isOnCurve } from "../src/pda.js";
import { canonicalize, CanonicalizationError } from "../src/jcs.js";
import { decodeInstruction, type Action } from "../src/decoders/index.js";
import type { ResolvedAccount } from "../src/alt.js";
import type { TransactionInstruction } from "@solana/web3.js";
import { AGENT, ALICE, DELEGATE, MALLORY, USDC, key, memo } from "./helpers.js";

function decode(ix: TransactionInstruction): Action | undefined {
  const accounts: ResolvedAccount[] = ix.keys.map((k) => ({
    address: k.pubkey.toBase58(),
    signer: k.isSigner,
    writable: k.isWritable,
    source: "static",
  }));
  return decodeInstruction({ programId: ix.programId.toBase58(), accounts, data: new Uint8Array(ix.data) });
}

describe("PDA / associated token address", () => {
  it("matches spl-token for the classic Token program", () => {
    for (let i = 1; i < 8; i++) {
      const owner = key(i);
      const expected = getAssociatedTokenAddressSync(USDC, owner, false, TOKEN_PROGRAM_ID).toBase58();
      expect(associatedTokenAddress(owner.toBase58(), USDC.toBase58(), TOKEN_PROGRAM_ID.toBase58())).toBe(expected);
    }
  });

  it("matches spl-token for Token-2022", () => {
    const expected = getAssociatedTokenAddressSync(USDC, AGENT, false, TOKEN_2022_PROGRAM_ID).toBase58();
    expect(associatedTokenAddress(AGENT.toBase58(), USDC.toBase58(), TOKEN_2022_PROGRAM_ID.toBase58())).toBe(expected);
  });

  it("agrees with web3.js on which points are on the ed25519 curve", () => {
    for (let i = 0; i < 64; i++) {
      const onCurveKey = Keypair.generate().publicKey;
      expect(isOnCurve(onCurveKey.toBytes())).toBe(PublicKey.isOnCurve(onCurveKey.toBytes()));
      const pda = getAssociatedTokenAddressSync(USDC, onCurveKey, false, TOKEN_PROGRAM_ID);
      expect(isOnCurve(pda.toBytes())).toBe(false);
    }
  });
});

describe("RFC 8785 canonical JSON", () => {
  it("sorts keys and strips whitespace", () => {
    expect(canonicalize({ b: 1, a: [true, null, "x"], c: { z: 0, y: -0 } })).toBe('{"a":[true,null,"x"],"b":1,"c":{"y":0,"z":0}}');
  });

  it("sorts by UTF-16 code units, as the RFC requires", () => {
    // U+20AC (euro) sorts after U+000F; a surrogate pair sorts by its high surrogate.
    expect(canonicalize({ "€": 1, "\u000f": 2, "😀": 3, a: 4 })).toBe('{"\\u000f":2,"a":4,"€":1,"😀":3}');
  });

  it("uses ECMAScript number formatting", () => {
    expect(canonicalize([1e21, 1.5, 0.000001, 1e-7])).toBe("[1e+21,1.5,0.000001,1e-7]");
  });

  it("refuses values that cannot be represented faithfully", () => {
    expect(() => canonicalize({ a: NaN })).toThrow(CanonicalizationError);
    expect(() => canonicalize({ a: 1n })).toThrow(CanonicalizationError);
    expect(() => canonicalize({ a: undefined })).toThrow(CanonicalizationError);
    expect(() => canonicalize(new Date(0))).toThrow(CanonicalizationError);
  });
});

describe("instruction decoders", () => {
  const ata = (owner: PublicKey, program = TOKEN_PROGRAM_ID) => getAssociatedTokenAddressSync(USDC, owner, false, program);

  it("decodes System Transfer", () => {
    const a = decode(SystemProgram.transfer({ fromPubkey: AGENT, toPubkey: ALICE, lamports: 42 }));
    expect(a).toEqual({ kind: "sol_transfer", from: AGENT.toBase58(), to: ALICE.toBase58(), lamports: 42n });
  });

  it("decodes System CreateAccount with lamports and owner", () => {
    const a = decode(
      SystemProgram.createAccount({ fromPubkey: AGENT, newAccountPubkey: key(50), lamports: 1000, space: 0, programId: TOKEN_PROGRAM_ID }),
    );
    expect(a).toMatchObject({ kind: "create_account", lamports: 1000n, owner: TOKEN_PROGRAM_ID.toBase58() });
  });

  it("blocks System Assign as an ownership hijack", () => {
    expect(decode(SystemProgram.assign({ accountPubkey: AGENT, programId: MALLORY }))).toMatchObject({ code: "ASSIGN_OWNER" });
  });

  it("blocks durable-nonce AdvanceNonceAccount", () => {
    const ix = SystemProgram.nonceAdvance({ noncePubkey: key(60), authorizedPubkey: AGENT });
    expect(decode(ix)).toMatchObject({ kind: "blocked", code: "SYSTEM_INSTRUCTION_NOT_ALLOWED" });
  });

  it("decodes TransferChecked with mint and decimals", () => {
    const a = decode(createTransferCheckedInstruction(ata(AGENT), USDC, ata(ALICE), AGENT, 1_500_000n, 6));
    expect(a).toMatchObject({ kind: "spl_transfer", mint: USDC.toBase58(), amount: 1_500_000n, decimals: 6 });
  });

  it("decodes plain Transfer with no mint", () => {
    const a = decode(createTransferInstruction(ata(AGENT), ata(ALICE), AGENT, 7n));
    expect(a).toMatchObject({ kind: "spl_transfer", mint: undefined, amount: 7n });
  });

  it("decodes Token-2022 instructions with the same layout", () => {
    const a = decode(createTransferCheckedInstruction(ata(AGENT, TOKEN_2022_PROGRAM_ID), USDC, ata(ALICE, TOKEN_2022_PROGRAM_ID), AGENT, 1n, 6, [], TOKEN_2022_PROGRAM_ID));
    expect(a).toMatchObject({ kind: "spl_transfer", program: TOKEN_2022_PROGRAM_ID.toBase58() });
  });

  it("blocks SetAuthority and CloseAccount", () => {
    expect(decode(createSetAuthorityInstruction(ata(AGENT), AGENT, AuthorityType.AccountOwner, MALLORY))).toMatchObject({ code: "SET_AUTHORITY" });
    expect(decode(createCloseAccountInstruction(ata(AGENT), MALLORY, AGENT))).toMatchObject({ code: "CLOSE_ACCOUNT" });
  });

  it("decodes ApproveChecked amounts as BigInt", () => {
    const a = decode(createApproveCheckedInstruction(ata(AGENT), USDC, DELEGATE, AGENT, 18446744073709551615n, 6));
    expect(a).toMatchObject({ kind: "spl_approve", amount: 18446744073709551615n });
  });

  it("decodes ATA CreateIdempotent", () => {
    const a = decode(createAssociatedTokenAccountIdempotentInstruction(AGENT, ata(ALICE), ALICE, USDC));
    expect(a).toMatchObject({ kind: "ata_create", owner: ALICE.toBase58(), idempotent: true });
  });

  it("decodes compute budget and memo", () => {
    expect(decode(ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 5000 }))).toEqual({ kind: "compute_unit_price", microLamports: 5000n });
    expect(decode(ComputeBudgetProgram.setComputeUnitLimit({ units: 300_000 }))).toEqual({ kind: "compute_unit_limit", units: 300_000 });
    expect(decode(memo("order #81"))).toEqual({ kind: "memo", text: "order #81" });
  });

  it("rejects instruction data with the wrong length", () => {
    const ix = SystemProgram.transfer({ fromPubkey: AGENT, toPubkey: ALICE, lamports: 1 });
    ix.data = Buffer.concat([ix.data, Buffer.from([0])]);
    expect(decode(ix)).toMatchObject({ kind: "blocked", code: "MALFORMED_INSTRUCTION" });
  });

  it("returns undefined for programs it does not know", () => {
    expect(decode({ programId: MALLORY, keys: [], data: Buffer.alloc(0) } as unknown as TransactionInstruction)).toBeUndefined();
  });
});
