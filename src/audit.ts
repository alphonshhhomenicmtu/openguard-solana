// Tamper-evident audit log.
//
// Each entry commits to the previous entry's hash:
//   hash = SHA-256( JCS({ seq, ts, prevHash, event }) )
// Editing, deleting, or reordering any entry breaks every later link, and
// verifyChain() reports the first bad sequence number.

import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import { createHash } from "node:crypto";
import { canonicalize } from "./jcs.js";

export const GENESIS_HASH = "0".repeat(64);

export interface AuditEntry {
  seq: number;
  ts: number;
  prevHash: string;
  event: Record<string, unknown>;
  hash: string;
}

export function hashEntry(e: Omit<AuditEntry, "hash">): string {
  return createHash("sha256")
    .update(canonicalize({ seq: e.seq, ts: e.ts, prevHash: e.prevHash, event: e.event }))
    .digest("hex");
}

export type ChainCheck = { ok: true; length: number; head: string } | { ok: false; brokenAt: number; reason: string };

const ENTRY_KEYS = "event,hash,prevHash,seq,ts";

export function verifyChain(entries: readonly AuditEntry[]): ChainCheck {
  let prev = GENESIS_HASH;
  for (const [i, e] of entries.entries()) {
    if (typeof e !== "object" || e === null || Array.isArray(e)) {
      return { ok: false, brokenAt: i, reason: "entry is not an object" };
    }
    if (Object.keys(e).sort().join(",") !== ENTRY_KEYS) {
      return { ok: false, brokenAt: i, reason: "entry has missing or unexpected fields" };
    }
    if (e.seq !== i) return { ok: false, brokenAt: i, reason: `expected seq ${i}, found ${String(e.seq)}` };
    if (!Number.isSafeInteger(e.ts)) return { ok: false, brokenAt: i, reason: "entry ts must be a safe integer" };
    if (e.prevHash !== prev) return { ok: false, brokenAt: i, reason: "prevHash does not match previous entry" };
    if (typeof e.hash !== "string" || typeof e.event !== "object" || e.event === null || Array.isArray(e.event)) {
      return { ok: false, brokenAt: i, reason: "entry hash or event is malformed" };
    }
    let expected: string;
    try {
      expected = hashEntry(e);
    } catch {
      return { ok: false, brokenAt: i, reason: "entry event cannot be canonicalized" };
    }
    if (expected !== e.hash) return { ok: false, brokenAt: i, reason: "entry hash does not match contents" };
    prev = e.hash;
  }
  return { ok: true, length: entries.length, head: prev };
}

export class AuditLog {
  private readonly entries: AuditEntry[] = [];
  private needsSeparator = false;

  /** @param file optional JSONL path; existing entries are loaded and verified. */
  constructor(private readonly file?: string) {
    if (file) mkdirSync(dirname(file), { recursive: true });
    if (file && existsSync(file)) {
      const text = readFileSync(file, "utf8");
      this.needsSeparator = text.length > 0 && !text.endsWith("\n");
      const lines = text.split("\n").filter((l) => l.trim() !== "");
      for (const line of lines) this.entries.push(JSON.parse(line) as AuditEntry);
      const check = verifyChain(this.entries);
      if (!check.ok) throw new Error(`audit log ${file} is corrupt at seq ${check.brokenAt}: ${check.reason}`);
    }
  }

  append(event: Record<string, unknown>, ts: number = Date.now()): AuditEntry {
    const last = this.entries.at(-1);
    const base = { seq: this.entries.length, ts, prevHash: last ? last.hash : GENESIS_HASH, event };
    const entry: AuditEntry = { ...base, hash: hashEntry(base) };
    if (this.file) {
      appendFileSync(this.file, (this.needsSeparator ? "\n" : "") + JSON.stringify(entry) + "\n");
      this.needsSeparator = false;
    }
    this.entries.push(structuredClone(entry));
    return entry;
  }

  all(): readonly AuditEntry[] {
    return structuredClone(this.entries);
  }

  get(seq: number): AuditEntry | undefined {
    return structuredClone(this.entries[seq]);
  }

  head(): string {
    return this.entries.at(-1)?.hash ?? GENESIS_HASH;
  }

  verify(): ChainCheck {
    return verifyChain(this.entries);
  }
}
