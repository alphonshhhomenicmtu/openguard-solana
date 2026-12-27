import { TOKEN_2022_PROGRAM } from "./programs.js";

export interface MintAccount { owner: string; data: Uint8Array }
export type MintResolver = (mint: string) => Promise<MintAccount | undefined>;

// SPL Token-2022 mint TLV identifiers and packed payload lengths.
const layouts = new Map<number, [string, number]>([
  [1, ["TransferFeeConfig", 108]],
  [3, ["MintCloseAuthority", 32]],
  [4, ["ConfidentialTransferMint", 65]],
  [6, ["DefaultAccountState", 1]],
  [9, ["NonTransferable", 0]],
  [12, ["PermanentDelegate", 32]],
  [14, ["TransferHook", 64]],
]);

/** Return every active or unsupported risk. Invalid mint layouts throw. */
export function inspectToken2022Mint(account: MintAccount): string[] {
  if (!account || typeof account !== "object" || !(account.data instanceof Uint8Array)) {
    throw new Error("Invalid mint account");
  }
  const b = Buffer.from(account.data.buffer, account.data.byteOffset, account.data.byteLength);
  if (account.owner !== TOKEN_2022_PROGRAM || b.length < 82 || b[45] !== 1 ||
      b.readUInt32LE(0) > 1 || b.readUInt32LE(46) > 1) throw new Error("Invalid mint header");
  if (b.length === 82) return [];
  if (b.length === 355 || b[165] !== 1 || b.subarray(82, 165).some(Boolean)) {
    throw new Error("Invalid extended mint");
  }
  const risks: string[] = [];
  const seen = new Set<number>();
  for (let i = 166; i < b.length;) {
    if (i + 4 > b.length) throw new Error("Truncated TLV header");
    const type = b.readUInt16LE(i);
    const length = b.readUInt16LE(i + 2);
    i += 4;
    const layout = layouts.get(type);
    if (!layout || seen.has(type) || layout[1] !== length || i + length > b.length) {
      throw new Error("Unsupported or malformed mint extension " + type);
    }
    seen.add(type);
    const value = b.subarray(i, i + length);
    i += length;
    // A fee schedule is inert only with immutable zero rates in BOTH epochs.
    const active = type === 1 ? value.subarray(0, 64).some(Boolean) ||
      value.readUInt16LE(88) !== 0 || value.readUInt16LE(106) !== 0
      : type === 6 ? value[0] !== 1
      : type === 9 || type === 4 || value.some(Boolean);
    if (active) risks.push(layout[0]);
  }
  return risks;
}
