import { describe, expect, it } from "vitest";
import { PublicKey, SystemProgram } from "@solana/web3.js";
import { decodeBase58, encodeBase58 } from "../src/base58.js";
import { decodeTransaction, parseTransactionInput, WireError } from "../src/wire.js";
import { AGENT, ALICE, ALT_ADDR, BLOCKHASH, key, legacyTx, lut, memo, v0Tx } from "./helpers.js";

const transfer = (lamports: number) => SystemProgram.transfer({ fromPubkey: AGENT, toPubkey: ALICE, lamports });

describe("wire decoder", () => {
  it("decodes a legacy transaction exactly like web3.js serialized it", () => {
    const bytes = legacyTx([transfer(5), memo("hi")]);
    const tx = decodeTransaction(bytes);
    expect(tx.message.version).toBe("legacy");
    expect(tx.message.header.numRequiredSignatures).toBe(1);
    expect(tx.message.staticAccountKeys[0]).toBe(AGENT.toBase58());
    expect(tx.message.recentBlockhash).toBe(BLOCKHASH);
    expect(tx.message.instructions).toHaveLength(2);
    expect(tx.signatures).toHaveLength(1);
  });

  it("decodes a v0 transaction with an address lookup table", () => {
    const table = lut(ALT_ADDR, [ALICE, key(40)]);
    const tx = decodeTransaction(v0Tx([transfer(5)], [table]));
    expect(tx.message.version).toBe(0);
    expect(tx.message.addressTableLookups).toHaveLength(1);
    expect(tx.message.addressTableLookups[0]!.accountKey).toBe(ALT_ADDR.toBase58());
    expect(tx.message.addressTableLookups[0]!.writableIndexes).toEqual([0]);
    expect(tx.message.staticAccountKeys).not.toContain(ALICE.toBase58());
  });

  it("returns the exact message bytes that a signer would sign", () => {
    const bytes = legacyTx([transfer(5)]);
    const tx = decodeTransaction(bytes);
    expect(Buffer.from(tx.message.bytes)).toEqual(Buffer.from(bytes.subarray(1 + 64)));
  });

  it("accepts base64 input", () => {
    const b64 = Buffer.from(legacyTx([transfer(5)])).toString("base64");
    expect(parseTransactionInput(b64).message.instructions).toHaveLength(1);
  });

  const malformed: [string, () => Uint8Array][] = [
    ["empty input", () => new Uint8Array(0)],
    ["truncated in the middle", () => legacyTx([transfer(5)]).slice(0, 90)],
    ["trailing garbage", () => Uint8Array.from([...legacyTx([transfer(5)]), 0])],
    ["oversized packet", () => new Uint8Array(1300).fill(1)],
    ["zero signature slots", () => Uint8Array.from([0, ...legacyTx([transfer(5)]).subarray(65)])],
    [
      "unsupported message version 1",
      () => {
        const b = v0Tx([transfer(5)]);
        b[65] = 0x81;
        return b;
      },
    ],
    [
      "program id index pointing at fee payer",
      () => {
        const b = legacyTx([memo("x")]);
        // layout: 1 sig-len + 64 sig + 3 header + 1 key-len + 2*32 keys + 32 blockhash + 1 ix-len
        b[1 + 64 + 3 + 1 + 64 + 32 + 1] = 0;
        return b;
      },
    ],
    [
      "program id index out of range",
      () => {
        const b = legacyTx([memo("x")]);
        b[1 + 64 + 3 + 1 + 64 + 32 + 1] = 9;
        return b;
      },
    ],
    [
      "signature count disagrees with header",
      () => {
        const b = legacyTx([transfer(5)]);
        b[65] = 2;
        return b;
      },
    ],
    [
      "non-canonical compact-u16",
      () => Uint8Array.from([0x81, 0x00, ...legacyTx([transfer(5)]).subarray(1)]),
    ],
    [
      "duplicate static account keys",
      () => {
        const b = legacyTx([transfer(5)]);
        const keysAt = 1 + 64 + 3 + 1;
        b.set(b.subarray(keysAt, keysAt + 32), keysAt + 32);
        return b;
      },
    ],
  ];

  for (const [name, build] of malformed) {
    it(`rejects malformed wire bytes: ${name}`, () => {
      expect(() => decodeTransaction(build())).toThrow(WireError);
    });
  }

  it("rejects non-base64 strings", () => {
    expect(() => parseTransactionInput("not base64 !!")).toThrow(WireError);
  });

  it("survives 2,000 random byte strings without throwing anything but WireError", () => {
    let seed = 12345;
    const rand = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) & 0xff;
    const base = legacyTx([transfer(5), memo("fuzz")]);
    for (let i = 0; i < 2000; i++) {
      const b = Uint8Array.from(base);
      for (let j = 0; j < 4; j++) b[rand() % b.length] = rand();
      try {
        decodeTransaction(b);
      } catch (err) {
        expect(err).toBeInstanceOf(WireError);
      }
    }
  });
});

describe("base58", () => {
  it("round-trips public keys and matches web3.js", () => {
    for (let i = 0; i < 20; i++) {
      const pk = key(i);
      expect(encodeBase58(pk.toBytes())).toBe(pk.toBase58());
      expect(new PublicKey(decodeBase58(pk.toBase58())).equals(pk)).toBe(true);
    }
  });

  it("preserves leading zero bytes", () => {
    const bytes = new Uint8Array(32);
    bytes[31] = 1;
    expect(decodeBase58(encodeBase58(bytes))).toEqual(bytes);
    expect(encodeBase58(new Uint8Array(32))).toBe("11111111111111111111111111111111");
  });

  it("rejects characters outside the alphabet", () => {
    expect(() => decodeBase58("0OIl")).toThrow();
  });
});
