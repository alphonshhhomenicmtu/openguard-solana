// Test fixtures. Transactions are built with the reference @solana/web3.js and
// @solana/spl-token encoders, so the SDK's own decoder is checked against the
// real wire format rather than against itself.
//
// Keys here are deterministic throwaway test keys. The SDK under test never
// receives any of them as a secret: it only sees public keys and bytes.

import { generateKeyPairSync, sign as edSign, type KeyObject } from "node:crypto";
import {
  AddressLookupTableAccount,
  Keypair,
  PublicKey,
  Transaction,
  TransactionInstruction,
  TransactionMessage,
  VersionedTransaction,
} from "@solana/web3.js";
import { encodeBase58 } from "../src/base58.js";
import { AuditLog } from "../src/audit.js";
import { Firewall } from "../src/firewall.js";
import { intentSigningBytes, INTENT_VERSION, type SignedIntent, type SolIntent } from "../src/intent.js";
import { parsePolicy, type Policy } from "../src/policy.js";
import { StaticLookupResolver } from "../src/alt.js";
import { FirewallState } from "../src/state.js";

export const T0 = Date.UTC(2026, 10, 30, 12, 0, 0);

export function key(n: number): PublicKey {
  return Keypair.fromSeed(new Uint8Array(32).fill(n)).publicKey;
}

export const AGENT = key(1);
export const ALICE = key(2); // allowlisted merchant
export const MALLORY = key(3); // attacker
export const DELEGATE = key(4);
export const USDC = key(10); // stand-in mint addresses
export const USDG = key(11);
export const ROUTER = key(20); // an opt-in opaque program
export const EVIL_PROGRAM = key(21);
export const ALT_ADDR = key(30);

export const BLOCKHASH = encodeBase58(new Uint8Array(32).fill(7));

export const BASE_POLICY = {
  agentWallet: AGENT.toBase58(),
  cluster: "devnet",
  caps: {
    SOL: { perTx: "1000000000", hourly: "2000000000", daily: "5000000000", holdAbove: "500000000" },
    [USDC.toBase58()]: { perTx: "100000000", hourly: "250000000", daily: "500000000", holdAbove: "50000000" },
  },
  extraPrograms: [{ programId: ROUTER.toBase58(), label: "test-router" }],
  approvalDelegates: [DELEGATE.toBase58()],
  maxPriorityFeeLamports: "100000",
};

export function policy(overrides: Record<string, unknown> = {}): Policy {
  return parsePolicy({ ...BASE_POLICY, ...overrides });
}

/** A test clock the caller moves explicitly. Time only ever reaches the firewall through FirewallOptions.clock. */
export interface ManualClock {
  now: () => number;
  set: (t: number) => void;
}

export function manualClock(start = T0): ManualClock {
  let t = start;
  return { now: () => t, set: (v) => (t = v) };
}

export function firewall(
  overrides: Record<string, unknown> = {},
  tables: Record<string, string[]> = {},
  clock?: () => number,
): Firewall {
  let now = T0;
  return new Firewall({
    policy: policy(overrides),
    state: new FirewallState(),
    audit: new AuditLog(),
    lookupResolver: new StaticLookupResolver(tables),
    clock: clock ?? (() => now++),
  });
}

export function legacyTx(ixs: TransactionInstruction[], payer: PublicKey = AGENT): Uint8Array {
  const tx = new Transaction({ feePayer: payer, recentBlockhash: BLOCKHASH });
  tx.add(...ixs);
  return new Uint8Array(tx.serialize({ requireAllSignatures: false, verifySignatures: false }));
}

export function v0Tx(
  ixs: TransactionInstruction[],
  luts: AddressLookupTableAccount[] = [],
  payer: PublicKey = AGENT,
): Uint8Array {
  const msg = new TransactionMessage({ payerKey: payer, recentBlockhash: BLOCKHASH, instructions: ixs }).compileToV0Message(luts);
  return new VersionedTransaction(msg).serialize();
}

export function lut(address: PublicKey, addresses: PublicKey[]): AddressLookupTableAccount {
  return new AddressLookupTableAccount({
    key: address,
    state: {
      deactivationSlot: BigInt("18446744073709551615"),
      lastExtendedSlot: 0,
      lastExtendedSlotStartIndex: 0,
      addresses,
    },
  });
}

export function memo(text: string): TransactionInstruction {
  return new TransactionInstruction({
    programId: new PublicKey("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"),
    keys: [],
    data: Buffer.from(text, "utf8"),
  });
}

export function opaque(programId: PublicKey, accounts: PublicKey[]): TransactionInstruction {
  return new TransactionInstruction({
    programId,
    keys: accounts.map((pubkey, i) => ({ pubkey, isSigner: i === 0, isWritable: true })),
    data: Buffer.from([1, 2, 3, 4]),
  });
}

// ------------------------------------------------ intents

export interface IntentSigner {
  publicKey: string;
  privateKey: KeyObject;
}

export function intentSigner(): IntentSigner {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const jwk = publicKey.export({ format: "jwk" });
  return { publicKey: encodeBase58(Buffer.from(jwk.x as string, "base64url")), privateKey };
}

export function makeIntent(over: Partial<SolIntent> = {}): SolIntent {
  return {
    version: INTENT_VERSION,
    kind: "transfer",
    cluster: "devnet",
    agent: AGENT.toBase58(),
    sessionId: "sess-1",
    asset: "SOL",
    recipient: ALICE.toBase58(),
    maxAmount: "300000000",
    nonce: "1",
    notBefore: T0 - 1_000,
    expiresAt: T0 + 60_000,
    ...over,
  };
}

/** Plays the orchestrator role: signs with its own key, outside the firewall. */
export function signIntent(signer: IntentSigner, intent: SolIntent): SignedIntent {
  const signature = encodeBase58(edSign(null, intentSigningBytes(intent), signer.privateKey));
  return { intent, signer: signer.publicKey, signature };
}
