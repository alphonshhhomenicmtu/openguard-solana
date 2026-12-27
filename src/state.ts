// Firewall state: spend ledger, replay guard, intent nonces, hold queue and
// revoked sessions. Kept in one snapshot so a single atomic write persists it.
//
// All amounts are BigInt in memory and decimal strings on disk.

import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

export interface SpendEntry {
  ts: number;
  sessionId: string;
  asset: string;
  amount: bigint;
  txHash: string;
}

export interface HoldItem {
  id: string;
  createdAt: number;
  expiresAt: number;
  sessionId: string;
  txHash: string;
  txBase64: string;
  reasons: string[];
  spend: Record<string, string>;
  intentSigner?: string;
  intentNonce?: string;
  intentExpiresAt?: number;
  status: "pending" | "approved" | "rejected" | "expired";
  decidedAt?: number;
  decidedBy?: string;
}

interface Snapshot {
  spends: { ts: number; sessionId: string; asset: string; amount: string; txHash: string }[];
  consumedTx: Record<string, number>;
  attempts: Record<string, number[]>;
  nonces: Record<string, string>;
  holds: HoldItem[];
  revoked: Record<string, string>;
}

export interface StateStore {
  load(): Snapshot | undefined;
  save(s: Snapshot): void;
}

export class MemoryStore implements StateStore {
  private snap: Snapshot | undefined;
  load(): Snapshot | undefined {
    return this.snap ? (JSON.parse(JSON.stringify(this.snap)) as Snapshot) : undefined;
  }
  save(s: Snapshot): void {
    this.snap = JSON.parse(JSON.stringify(s)) as Snapshot;
  }
}

/** JSON file store with write-to-temp-then-rename so a crash never leaves half a file. */
export class FileStore implements StateStore {
  constructor(private readonly path: string) {}
  load(): Snapshot | undefined {
    if (!existsSync(this.path)) return undefined;
    return JSON.parse(readFileSync(this.path, "utf8")) as Snapshot;
  }
  save(s: Snapshot): void {
    mkdirSync(dirname(this.path), { recursive: true });
    const tmp = `${this.path}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(s, null, 2));
    renameSync(tmp, this.path);
  }
}

export interface WindowUsage {
  hourly: bigint;
  daily: bigint;
}

export class FirewallState {
  private spends: SpendEntry[] = [];
  private consumedTx = new Map<string, number>();
  private attempts = new Map<string, number[]>();
  private nonces = new Map<string, bigint>();
  private holds = new Map<string, HoldItem>();
  private revoked = new Map<string, string>();

  constructor(private readonly store: StateStore = new MemoryStore()) {
    const s = store.load();
    if (!s) return;
    if (
      typeof s !== "object" || Array.isArray(s) ||
      !Array.isArray(s.spends) || !Array.isArray(s.holds) ||
      typeof s.consumedTx !== "object" || s.consumedTx === null || Array.isArray(s.consumedTx) ||
      typeof s.attempts !== "object" || s.attempts === null || Array.isArray(s.attempts) ||
      typeof s.nonces !== "object" || s.nonces === null || Array.isArray(s.nonces) ||
      typeof s.revoked !== "object" || s.revoked === null || Array.isArray(s.revoked)
    ) {
      throw new Error("corrupt state snapshot");
    }
    this.spends = s.spends.map((e) => ({ ...e, amount: BigInt(e.amount) }));
    this.consumedTx = new Map(Object.entries(s.consumedTx));
    this.attempts = new Map(Object.entries(s.attempts));
    this.nonces = new Map(Object.entries(s.nonces).map(([k, v]) => [k, BigInt(v)]));
    this.holds = new Map(s.holds.map((h) => [h.id, h]));
    this.revoked = new Map(Object.entries(s.revoked));
  }

  persist(): void {
    this.store.save({
      spends: this.spends.map((e) => ({ ...e, amount: e.amount.toString() })),
      consumedTx: Object.fromEntries(this.consumedTx),
      attempts: Object.fromEntries(this.attempts),
      nonces: Object.fromEntries([...this.nonces].map(([k, v]) => [k, v.toString()])),
      holds: [...this.holds.values()],
      revoked: Object.fromEntries(this.revoked),
    });
  }

  // ------------------------------------------------ spend ledger

  /** Rolling usage for one asset. Caps apply across all sessions of this agent. */
  usage(asset: string, now: number): WindowUsage {
    let hourly = 0n;
    let daily = 0n;
    for (const e of this.spends) {
      if (e.asset !== asset) continue;
      const age = now - e.ts;
      if (age < 0 || age >= DAY) continue;
      daily += e.amount;
      if (age < HOUR) hourly += e.amount;
    }
    return { hourly, daily };
  }

  recordSpend(entries: SpendEntry[]): void {
    this.spends.push(...entries);
  }

  prune(now: number): void {
    this.spends = this.spends.filter((e) => now - e.ts < DAY);
    for (const [k, list] of this.attempts) {
      const kept = list.filter((t) => now - t < DAY);
      if (kept.length === 0) this.attempts.delete(k);
      else this.attempts.set(k, kept);
    }
  }

  // ------------------------------------------------ replay guard

  isConsumed(txHash: string): boolean {
    return this.consumedTx.has(txHash);
  }

  consume(txHash: string, now: number): void {
    this.consumedTx.set(txHash, now);
  }

  /** Records an attempt and returns how many attempts fall inside the window (including this one). */
  noteAttempt(key: string, now: number, windowMs: number): number {
    const list = (this.attempts.get(key) ?? []).filter((t) => now - t < windowMs);
    list.push(now);
    this.attempts.set(key, list);
    return list.length;
  }

  // ------------------------------------------------ intent nonces

  lastNonce(signer: string): bigint | undefined {
    return this.nonces.get(signer);
  }

  useNonce(signer: string, nonce: bigint): void {
    const prev = this.nonces.get(signer);
    if (prev !== undefined && nonce <= prev) throw new Error("nonce must increase");
    this.nonces.set(signer, nonce);
  }

  // ------------------------------------------------ sessions

  revoke(sessionId: string, reason: string): void {
    this.revoked.set(sessionId, reason);
  }

  revokedReason(sessionId: string): string | undefined {
    return this.revoked.get(sessionId);
  }

  // ------------------------------------------------ hold queue

  addHold(item: HoldItem): void {
    this.holds.set(item.id, item);
  }

  getHold(id: string): HoldItem | undefined {
    return this.holds.get(id);
  }

  listHolds(now: number): HoldItem[] {
    for (const h of this.holds.values()) {
      // Older signed holds lack a verifiable deadline. Require a fresh intent.
      const staleIntent = h.intentSigner !== undefined &&
        (h.intentExpiresAt === undefined || now >= h.intentExpiresAt);
      if (h.status === "pending" && (now >= h.expiresAt || staleIntent)) h.status = "expired";
    }
    return [...this.holds.values()];
  }

  /** Held but undecided spend, so parallel holds cannot jointly exceed a cap after approval. */
  pendingHoldSpend(asset: string, now: number): bigint {
    let total = 0n;
    for (const h of this.listHolds(now)) {
      if (h.status === "pending" && Object.prototype.hasOwnProperty.call(h.spend, asset) && h.spend[asset] !== undefined) {
        total += BigInt(h.spend[asset]!);
      }
    }
    return total;
  }
}
