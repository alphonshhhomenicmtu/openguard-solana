// Program-derived address derivation without @solana/web3.js.
//
// A PDA must lie OFF the ed25519 curve. We check that by attempting point
// decompression with BigInt field arithmetic (p = 2^255 - 19).

import { createHash } from "node:crypto";
import { decodePubkey, encodeBase58 } from "./base58.js";
import { ASSOCIATED_TOKEN_PROGRAM } from "./programs.js";

const P = (1n << 255n) - 19n;
const D = mod(-121665n * inv(121666n));

function mod(a: bigint): bigint {
  const r = a % P;
  return r >= 0n ? r : r + P;
}

function pow(base: bigint, exp: bigint): bigint {
  let result = 1n;
  let b = mod(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % P;
    b = (b * b) % P;
    e >>= 1n;
  }
  return result;
}

function inv(a: bigint): bigint {
  return pow(a, P - 2n);
}

/** True if the 32 bytes decode to a canonical ed25519 point (matches Solana PublicKey.isOnCurve). */
export function isOnCurve(bytes: Uint8Array): boolean {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 32) return false;
  const sign = (bytes[31]! & 0x80) !== 0;
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(bytes[i]!);
  y &= (1n << 255n) - 1n; // drop the x sign bit
  if (y >= P) return false; // non-canonical y does not decompress
  const y2 = (y * y) % P;
  const u = mod(y2 - 1n);
  const v = mod(D * y2 + 1n);
  if (u === 0n) return !sign; // x = 0 with sign bit set is non-canonical
  // x^2 = u / v has a solution iff (u/v) is a quadratic residue (Euler's criterion).
  const x2 = (u * inv(v)) % P;
  return pow(x2, (P - 1n) / 2n) === 1n;
}

const PDA_MARKER = new TextEncoder().encode("ProgramDerivedAddress");
const MAX_SEEDS = 16;

export function createProgramAddress(seeds: Uint8Array[], programId: string): string | undefined {
  if (seeds.length > MAX_SEEDS) throw new Error(`PDA exceeds maximum ${MAX_SEEDS} seeds`);
  const h = createHash("sha256");
  for (const s of seeds) {
    if (s.length > 32) throw new Error("PDA seed longer than 32 bytes");
    h.update(s);
  }
  h.update(decodePubkey(programId));
  h.update(PDA_MARKER);
  const out = new Uint8Array(h.digest());
  return isOnCurve(out) ? undefined : encodeBase58(out);
}

export function findProgramAddress(seeds: Uint8Array[], programId: string): [string, number] {
  for (let bump = 255; bump >= 0; bump--) {
    const addr = createProgramAddress([...seeds, Uint8Array.of(bump)], programId);
    if (addr !== undefined) return [addr, bump];
  }
  throw new Error("no viable PDA bump");
}

const MAX_ATA_CACHE = 4096;
const ataCache = new Map<string, string>();

/** Associated token account for (owner, token program, mint). */
export function associatedTokenAddress(owner: string, mint: string, tokenProgram: string): string {
  const key = `${owner}:${mint}:${tokenProgram}`;
  const hit = ataCache.get(key);
  if (hit !== undefined) return hit;
  const [addr] = findProgramAddress(
    [decodePubkey(owner), decodePubkey(tokenProgram), decodePubkey(mint)],
    ASSOCIATED_TOKEN_PROGRAM,
  );
  if (ataCache.size >= MAX_ATA_CACHE) {
    const oldest = ataCache.keys().next().value;
    if (oldest !== undefined) ataCache.delete(oldest);
  }
  ataCache.set(key, addr);
  return addr;
}
