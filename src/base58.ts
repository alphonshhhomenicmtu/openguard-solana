// Bitcoin-alphabet base58, as used for Solana public keys and signatures.
// Implemented locally so the SDK has zero runtime dependencies.

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const INDEX = new Map<string, number>([...ALPHABET].map((c, i) => [c, i]));

export function encodeBase58(bytes: Uint8Array): string {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;

  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);

  let out = "";
  while (n > 0n) {
    out = ALPHABET[Number(n % 58n)] + out;
    n /= 58n;
  }
  return "1".repeat(zeros) + out;
}

export function decodeBase58(text: string): Uint8Array {
  if (text.length === 0) throw new Error("base58: empty string");
  let zeros = 0;
  while (zeros < text.length && text[zeros] === "1") zeros++;

  let n = 0n;
  for (const c of text) {
    const v = INDEX.get(c);
    if (v === undefined) throw new Error(`base58: invalid character ${JSON.stringify(c)}`);
    n = n * 58n + BigInt(v);
  }

  const body: number[] = [];
  while (n > 0n) {
    body.unshift(Number(n & 0xffn));
    n >>= 8n;
  }
  return Uint8Array.from([...new Array<number>(zeros).fill(0), ...body]);
}

/** Decode a base58 Solana public key and require exactly 32 bytes. */
export function decodePubkey(text: string): Uint8Array {
  const bytes = decodeBase58(text);
  if (bytes.length !== 32) throw new Error(`pubkey must be 32 bytes, got ${bytes.length}`);
  return bytes;
}

export function isPubkey(text: string): boolean {
  try {
    decodePubkey(text);
    return true;
  } catch {
    return false;
  }
}
