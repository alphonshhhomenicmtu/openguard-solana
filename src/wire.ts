// Strict decoder for the Solana transaction wire format (legacy and v0).
//
// Every read is bounds-checked. Any inconsistency (truncated input, trailing
// bytes, out-of-range account index, oversized compact-u16) raises WireError,
// and the firewall turns that into a Reject. We never "best-effort" parse.

import { encodeBase58 } from "./base58.js";

export class WireError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WireError";
  }
}

/** Hard ceiling from the Solana runtime: a serialized transaction fits in one packet. */
export const PACKET_DATA_SIZE = 1232;

export interface CompiledInstruction {
  programIdIndex: number;
  accountIndexes: number[];
  data: Uint8Array;
}

export interface LookupTableRef {
  accountKey: string;
  writableIndexes: number[];
  readonlyIndexes: number[];
}

export interface MessageHeader {
  numRequiredSignatures: number;
  numReadonlySignedAccounts: number;
  numReadonlyUnsignedAccounts: number;
}

export interface DecodedMessage {
  version: "legacy" | 0;
  header: MessageHeader;
  staticAccountKeys: string[];
  recentBlockhash: string;
  instructions: CompiledInstruction[];
  addressTableLookups: LookupTableRef[];
  /** Exact serialized message bytes (what signers sign). */
  bytes: Uint8Array;
}

export interface DecodedTransaction {
  signatures: Uint8Array[];
  message: DecodedMessage;
}

class Reader {
  private pos = 0;
  constructor(private readonly buf: Uint8Array) {}

  get offset(): number {
    return this.pos;
  }

  get remaining(): number {
    return this.buf.length - this.pos;
  }

  u8(what: string): number {
    if (this.pos >= this.buf.length) throw new WireError(`truncated while reading ${what}`);
    return this.buf[this.pos++]!;
  }

  slice(start: number, end: number): Uint8Array {
    return this.buf.slice(start, end);
  }

  peek(): number {
    if (this.pos >= this.buf.length) throw new WireError("truncated");
    return this.buf[this.pos]!;
  }

  bytes(n: number, what: string): Uint8Array {
    if (n < 0 || this.pos + n > this.buf.length) {
      throw new WireError(`truncated while reading ${what} (need ${n}, have ${this.remaining})`);
    }
    const out = this.buf.slice(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  /** compact-u16 ("shortvec"): 1-3 bytes, little-endian 7-bit groups, canonical only. */
  shortvec(what: string): number {
    let value = 0;
    for (let i = 0; i < 3; i++) {
      const byte = this.u8(what);
      const part = byte & 0x7f;
      if (i === 2 && (byte & 0x80 || part > 0x03)) {
        throw new WireError(`compact-u16 overflow in ${what}`);
      }
      value |= part << (7 * i);
      if ((byte & 0x80) === 0) {
        if (i > 0 && byte === 0) throw new WireError(`non-canonical compact-u16 in ${what}`);
        return value;
      }
    }
    throw new WireError(`compact-u16 too long in ${what}`);
  }
}

function readIndexList(r: Reader, what: string): number[] {
  const len = r.shortvec(`${what} length`);
  if (len > r.remaining) throw new WireError(`${what} length ${len} exceeds input`);
  return Array.from(r.bytes(len, what));
}

export function decodeMessage(input: Uint8Array): DecodedMessage {
  if (!(input instanceof Uint8Array)) throw new WireError("message must be a Uint8Array");
  const r = new Reader(input);
  const message = readMessage(r);
  if (r.remaining !== 0) throw new WireError(`${r.remaining} trailing bytes after message`);
  return message;
}

function readMessage(r: Reader): DecodedMessage {
  const start = r.offset;
  let version: "legacy" | 0 = "legacy";
  if (r.peek() & 0x80) {
    const v = r.u8("version prefix") & 0x7f;
    if (v !== 0) throw new WireError(`unsupported message version ${v}`);
    version = 0;
  }

  const header: MessageHeader = {
    numRequiredSignatures: r.u8("header.numRequiredSignatures"),
    numReadonlySignedAccounts: r.u8("header.numReadonlySignedAccounts"),
    numReadonlyUnsignedAccounts: r.u8("header.numReadonlyUnsignedAccounts"),
  };

  const keyCount = r.shortvec("account keys length");
  if (keyCount * 32 > r.remaining) throw new WireError(`account key count ${keyCount} exceeds input`);
  const staticAccountKeys: string[] = [];
  for (let i = 0; i < keyCount; i++) staticAccountKeys.push(encodeBase58(r.bytes(32, "account key")));

  if (header.numRequiredSignatures === 0) throw new WireError("message requires zero signatures");
  if (header.numRequiredSignatures > keyCount) throw new WireError("more signers than account keys");
  if (header.numReadonlySignedAccounts >= header.numRequiredSignatures) {
    throw new WireError("fee payer cannot be read-only");
  }
  if (header.numReadonlyUnsignedAccounts > keyCount - header.numRequiredSignatures) {
    throw new WireError("read-only unsigned count exceeds unsigned keys");
  }
  if (new Set(staticAccountKeys).size !== staticAccountKeys.length) {
    throw new WireError("duplicate static account key");
  }

  const recentBlockhash = encodeBase58(r.bytes(32, "recent blockhash"));

  const ixCount = r.shortvec("instructions length");
  if (ixCount > r.remaining) throw new WireError(`instruction count ${ixCount} exceeds input`);
  const instructions: CompiledInstruction[] = [];
  for (let i = 0; i < ixCount; i++) {
    const programIdIndex = r.u8("program id index");
    const accountIndexes = readIndexList(r, "instruction accounts");
    const dataLen = r.shortvec("instruction data length");
    const data = r.bytes(dataLen, "instruction data");
    instructions.push({ programIdIndex, accountIndexes, data });
  }

  const addressTableLookups: LookupTableRef[] = [];
  if (version === 0) {
    const lookupCount = r.shortvec("address table lookups length");
    if (lookupCount * 34 > r.remaining) throw new WireError("lookup count exceeds input");
    for (let i = 0; i < lookupCount; i++) {
      const accountKey = encodeBase58(r.bytes(32, "lookup table key"));
      const writableIndexes = readIndexList(r, "lookup writable indexes");
      const readonlyIndexes = readIndexList(r, "lookup readonly indexes");
      if (writableIndexes.length + readonlyIndexes.length === 0) {
        throw new WireError("empty address table lookup");
      }
      addressTableLookups.push({ accountKey, writableIndexes, readonlyIndexes });
    }
  }

  const loaded = addressTableLookups.reduce(
    (n, l) => n + l.writableIndexes.length + l.readonlyIndexes.length,
    0,
  );
  const totalKeys = keyCount + loaded;
  if (totalKeys > 256) throw new WireError("more than 256 accounts referenced");

  for (const [i, ix] of instructions.entries()) {
    // Program IDs must be static keys: the runtime forbids loading them from ALTs.
    if (ix.programIdIndex >= keyCount) {
      throw new WireError(`instruction ${i} program id index ${ix.programIdIndex} is not a static key`);
    }
    if (ix.programIdIndex === 0) throw new WireError(`instruction ${i} uses the fee payer as program`);
    for (const a of ix.accountIndexes) {
      if (a >= totalKeys) throw new WireError(`instruction ${i} account index ${a} out of range`);
    }
  }

  return {
    version,
    header,
    staticAccountKeys,
    recentBlockhash,
    instructions,
    addressTableLookups,
    bytes: r.slice(start, r.offset),
  };
}

export function decodeTransaction(input: Uint8Array): DecodedTransaction {
  if (!(input instanceof Uint8Array)) throw new WireError("transaction must be a Uint8Array");
  if (input.length === 0) throw new WireError("empty transaction");
  if (input.length > PACKET_DATA_SIZE) {
    throw new WireError(`transaction is ${input.length} bytes; limit is ${PACKET_DATA_SIZE}`);
  }
  const r = new Reader(input);
  const sigCount = r.shortvec("signatures length");
  if (sigCount === 0) throw new WireError("transaction carries zero signature slots");
  if (sigCount * 64 > r.remaining) throw new WireError(`signature count ${sigCount} exceeds input`);
  const signatures: Uint8Array[] = [];
  for (let i = 0; i < sigCount; i++) signatures.push(r.bytes(64, "signature"));

  const message = readMessage(r);
  if (r.remaining !== 0) throw new WireError(`${r.remaining} trailing bytes after transaction`);
  if (sigCount !== message.header.numRequiredSignatures) {
    throw new WireError(
      `signature slots (${sigCount}) do not match required signatures (${message.header.numRequiredSignatures})`,
    );
  }
  return { signatures, message };
}

/** Accept a transaction as raw bytes or canonical base64. Base58 and other encodings are rejected. */
export function parseTransactionInput(input: Uint8Array | string): DecodedTransaction {
  if (typeof input !== "string") return decodeTransaction(input);
  const text = input.trim();
  if (text.length > 4 * Math.ceil(PACKET_DATA_SIZE / 3)) throw new WireError("transaction exceeds packet size");
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(text) || text.length % 4 !== 0) {
    throw new WireError("transaction string is not canonical base64");
  }
  const bytes = Buffer.from(text, "base64");
  if (bytes.toString("base64") !== text) throw new WireError("transaction string is not canonical base64");
  return decodeTransaction(Uint8Array.from(bytes));
}
