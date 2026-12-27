// Address Lookup Table resolution for v0 messages.
//
// The resolver is pluggable: tests use a static map, production uses RPC.
// Resolution fails closed: a missing, deactivated, or too-short table is an
// error, never a silent skip, because an unresolved index could hide the
// real recipient of a transfer.

import { encodeBase58, isPubkey } from "./base58.js";
import type { DecodedMessage } from "./wire.js";
import { U64_MAX } from "./programs.js";

export class LookupError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LookupError";
  }
}

export interface LookupTableState {
  addresses: string[];
  /** u64::MAX means active. Anything else means the table is being closed. */
  deactivationSlot: bigint;
}

export interface LookupTableResolver {
  resolve(tableAddress: string): Promise<LookupTableState | undefined>;
}

const LOOKUP_TABLE_META_SIZE = 56;
const MAX_LOOKUP_TABLE_ADDRESSES = 256;

/** Parse the raw account data of an Address Lookup Table account. */
export function parseLookupTableAccount(data: Uint8Array): LookupTableState {
  if (!(data instanceof Uint8Array)) throw new LookupError("lookup table account data must be a Uint8Array");
  if (data.length < LOOKUP_TABLE_META_SIZE) throw new LookupError("lookup table account too short");
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const discriminator = view.getUint32(0, true);
  if (discriminator !== 1) throw new LookupError(`not a lookup table (discriminator ${discriminator})`);
  const deactivationSlot = view.getBigUint64(4, true);
  if (data[21]! > 1) throw new LookupError(`invalid lookup table authority flag (${data[21]})`);
  const body = data.length - LOOKUP_TABLE_META_SIZE;
  if (body % 32 !== 0) throw new LookupError("lookup table address area is not a multiple of 32");
  if (body / 32 > MAX_LOOKUP_TABLE_ADDRESSES) {
    throw new LookupError(`lookup table exceeds ${MAX_LOOKUP_TABLE_ADDRESSES} addresses`);
  }
  const addresses: string[] = [];
  for (let off = LOOKUP_TABLE_META_SIZE; off < data.length; off += 32) {
    addresses.push(encodeBase58(data.subarray(off, off + 32)));
  }
  return { addresses, deactivationSlot };
}

export class StaticLookupResolver implements LookupTableResolver {
  constructor(private readonly tables: Record<string, string[]>) {}
  async resolve(tableAddress: string): Promise<LookupTableState | undefined> {
    if (!Object.prototype.hasOwnProperty.call(this.tables, tableAddress)) return undefined;
    const addresses = this.tables[tableAddress];
    return Array.isArray(addresses) ? { addresses, deactivationSlot: U64_MAX } : undefined;
  }
}

export interface ResolvedAccount {
  address: string;
  writable: boolean;
  signer: boolean;
  /** Where the key came from, for audit and error messages. */
  source: "static" | { table: string; index: number };
}

/**
 * Build the full account list a v0 message will see at runtime:
 * static keys, then every lookup's writable keys, then every lookup's
 * read-only keys (this is the order the runtime uses).
 */
export async function resolveAccounts(
  message: DecodedMessage,
  resolver: LookupTableResolver | undefined,
): Promise<ResolvedAccount[]> {
  const { header, staticAccountKeys } = message;
  const n = staticAccountKeys.length;
  const accounts: ResolvedAccount[] = staticAccountKeys.map((address, i) => ({
    address,
    signer: i < header.numRequiredSignatures,
    writable:
      i < header.numRequiredSignatures
        ? i < header.numRequiredSignatures - header.numReadonlySignedAccounts
        : i < n - header.numReadonlyUnsignedAccounts,
    source: "static" as const,
  }));

  if (message.addressTableLookups.length === 0) return accounts;
  if (!resolver) throw new LookupError("message uses address lookup tables but no resolver is configured");

  const writable: ResolvedAccount[] = [];
  const readonly: ResolvedAccount[] = [];
  for (const lookup of message.addressTableLookups) {
    const table = await resolver.resolve(lookup.accountKey);
    if (!table) throw new LookupError(`lookup table ${lookup.accountKey} not found`);
    if (table.deactivationSlot !== U64_MAX) {
      throw new LookupError(`lookup table ${lookup.accountKey} is deactivated`);
    }
    if (!Array.isArray(table.addresses) || table.addresses.length > MAX_LOOKUP_TABLE_ADDRESSES) {
      throw new LookupError(`lookup table ${lookup.accountKey} has an invalid address list`);
    }
    const pick = (index: number, isWritable: boolean): ResolvedAccount => {
      const address = table.addresses[index];
      if (typeof address !== "string" || !isPubkey(address)) {
        throw new LookupError(`lookup table ${lookup.accountKey} has invalid or missing index ${index}`);
      }
      return { address, writable: isWritable, signer: false, source: { table: lookup.accountKey, index } };
    };
    for (const i of lookup.writableIndexes) writable.push(pick(i, true));
    for (const i of lookup.readonlyIndexes) readonly.push(pick(i, false));
  }
  const all = [...accounts, ...writable, ...readonly];
  // The runtime rejects a key loaded twice; so do we, before any decoding.
  const seen = new Set<string>();
  for (const a of all) {
    if (seen.has(a.address)) throw new LookupError(`account ${a.address} is loaded twice`);
    seen.add(a.address);
  }
  return all;
}
