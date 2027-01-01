import { describe, expect, it } from "vitest";
import { FirewallState, type StateStore } from "../src/state.js";
import { GrokGuardState, GrokPolicyError, parseGrokToolPolicy } from "../src/grok-adapter.js";

function storeWith(snapshot: unknown): StateStore {
  return {
    load: () => snapshot as ReturnType<StateStore["load"]>,
    save: () => {},
  };
}

describe("Timestamp, snapshot integrity, and policy edge-case hardening", () => {
  describe("FirewallState clock & snapshot integrity", () => {
    it("rejects non-finite clock values instead of bypassing caps or wiping spend ledger", () => {
      const state = new FirewallState();
      const base = 1_700_000_000_000;
      state.recordSpend([{ ts: base, sessionId: "s1", asset: "SOL", amount: 500n, txHash: "tx1" }]);
      state.noteAttempt("s1:tx1", base, 60_000);

      for (const badNow of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, base + 0.5]) {
        expect(() => state.usage("SOL", badNow)).toThrow(/safe integer/i);
        expect(() => state.listHolds(badNow)).toThrow(/safe integer/i);
        expect(() => state.prune(badNow)).toThrow(/safe integer/i);
        expect(() => state.noteAttempt("s1:tx2", badNow, 60_000)).toThrow(/safe integer/i);
      }

      // Spend ledger must remain intact after rejected prune attempts.
      expect(state.usage("SOL", base + 1_000).hourly).toBe(500n);
      expect(state.usage("SOL", base + 1_000).daily).toBe(500n);
    });

    it("rejects corrupt snapshots with negative spend, malformed amount, or invalid nonces", () => {
      const baseSnap = {
        spends: [{ ts: 1_700_000_000_000, sessionId: "s1", asset: "SOL", amount: "100", txHash: "tx1" }],
        consumedTx: {},
        attempts: {},
        nonces: {},
        holds: [],
        revoked: {},
      };

      expect(() => new FirewallState(storeWith({
        ...baseSnap,
        spends: [{ ...baseSnap.spends[0], amount: "-999999" }],
      }))).toThrow(/corrupt state snapshot/i);

      expect(() => new FirewallState(storeWith({
        ...baseSnap,
        spends: [{ ...baseSnap.spends[0], amount: "1e5" }],
      }))).toThrow(/corrupt state snapshot/i);

      expect(() => new FirewallState(storeWith({
        ...baseSnap,
        spends: [{ ...baseSnap.spends[0], ts: Number.NaN }],
      }))).toThrow(/corrupt state snapshot/i);

      expect(() => new FirewallState(storeWith({
        ...baseSnap,
        nonces: { signer1: "-1" },
      }))).toThrow(/corrupt state snapshot/i);

      expect(() => new FirewallState(storeWith({
        ...baseSnap,
        holds: [{
          id: "h1",
          createdAt: 1_700_000_000_000,
          expiresAt: 1_700_000_060_000,
          sessionId: "s1",
          txHash: "tx1",
          txBase64: "AAAA",
          reasons: ["HOLD_AMOUNT"],
          spend: { SOL: "-500" },
          status: "pending",
        }],
      }))).toThrow(/corrupt state snapshot/i);
    });
  });

  describe("GrokGuardState clock integrity", () => {
    it("rejects non-finite clock values instead of returning 0n usage or wiping spend ledger", () => {
      const state = new GrokGuardState();
      const base = 1_700_000_000_000;
      state.recordSpend({
        ts: base,
        sessionId: "s1",
        asset: "SOL",
        amount: 1_000n,
        toolCallId: "tc1",
        toolName: "transfer",
      });

      for (const badNow of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, base + 0.25]) {
        expect(() => state.usage("SOL", badNow, 3_600_000)).toThrow(/safe integer/i);
        expect(() => state.prune(badNow)).toThrow(/safe integer/i);
      }

      // Rolling spend record must still exist after rejected prune calls.
      expect(state.usage("SOL", base + 5_000, 3_600_000).window).toBe(1_000n);
      expect(state.usage("SOL", base + 5_000, 3_600_000).daily).toBe(1_000n);
    });
  });

  describe("parseGrokToolPolicy spend field strictness", () => {
    it("fails loudly on non-boolean requireBase58Recipient / allowSafeIntegerAmount typos", () => {
      expect(() =>
        parseGrokToolPolicy({
          allowedTools: {
            pay: {
              spend: {
                asset: "SOL",
                amountField: "amount",
                recipientField: "to",
                requireBase58Recipient: "true",
              },
            },
          },
        }),
      ).toThrow(GrokPolicyError);

      expect(() =>
        parseGrokToolPolicy({
          allowedTools: {
            pay: {
              spend: {
                asset: "SOL",
                amountField: "amount",
                allowSafeIntegerAmount: "false",
              },
            },
          },
        }),
      ).toThrow(GrokPolicyError);
    });

    it("fails loudly on empty or non-string recipientField, asset, assetField, or defaultAsset", () => {
      expect(() =>
        parseGrokToolPolicy({
          allowedTools: {
            pay: {
              spend: {
                asset: "SOL",
                amountField: "amount",
                recipientField: "",
              },
            },
          },
        }),
      ).toThrow(GrokPolicyError);

      expect(() =>
        parseGrokToolPolicy({
          allowedTools: {
            pay: {
              spend: {
                assetField: "mint",
                defaultAsset: 123,
                amountField: "amount",
              },
            },
          },
        }),
      ).toThrow(GrokPolicyError);

      expect(() =>
        parseGrokToolPolicy({
          allowedTools: {
            pay: {
              spend: {
                asset: "   ",
                amountField: "amount",
              },
            },
          },
        }),
      ).toThrow(GrokPolicyError);
    });
  });
});
