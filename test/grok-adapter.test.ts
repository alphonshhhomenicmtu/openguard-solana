import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { inspect } from "node:util";
import { AuditLog } from "../src/audit.js";
import {
  GROK_MODELS,
  GROK_RECEIPT_VERSION,
  GrokClient,
  GrokClientError,
  GrokGuardState,
  GrokPolicyError,
  GrokToolGuard,
  REDACTED,
  grokPolicyFromSolanaPolicy,
  guardGrokToolCalls,
  mcpToolsToGrokTools,
  parseGrokToolPolicy,
  parseStrictJsonObject,
  redactHeaders,
  redactSecrets,
  resolveXaiEndpoint,
  type GrokChatCompletion,
  type GrokFetchLike,
  type GrokToolPolicy,
} from "../src/grok-adapter.js";
import { TOOLS } from "../src/mcp/server.js";
import { ALICE, MALLORY, T0, USDC, manualClock, policy as solanaPolicy } from "./helpers.js";

// Synthetic fixture keys constructed dynamically so static secret scanners do not see key literals.
const FAKE_XAI_KEY = ["xai", "unit", "test", "fixture", "0001"].join("-");
const FAKE_BEARER = ["bearer", "fixture", "token", "value", "0002"].join("_");

function makePolicy(overrides: Record<string, unknown> = {}): GrokToolPolicy {
  return parseGrokToolPolicy({
    allowedTools: {
      openguard_quote_policy: {
        allowedArgs: [],
      },
      transfer_sol: {
        requiredArgs: ["recipient", "amount", "idempotencyKey"],
        allowedArgs: ["recipient", "amount", "idempotencyKey", "memo"],
        requireIdempotencyKey: true,
        spend: {
          asset: "SOL",
          amountField: "amount",
          recipientField: "recipient",
          requireBase58Recipient: true,
        },
      },
      transfer_asset: {
        requiredArgs: ["asset", "recipient", "amount", "idempotencyKey"],
        allowedArgs: ["asset", "recipient", "amount", "idempotencyKey"],
        requireIdempotencyKey: true,
        spend: {
          assetField: "asset",
          amountField: "amount",
          recipientField: "recipient",
        },
      },
    },
    caps: {
      SOL: {
        perCall: "100000000",
        window: "250000000",
        windowMs: 3_600_000,
        daily: "500000000",
        holdAbove: "80000000",
      },
      [USDC.toBase58()]: {
        perCall: "50000000",
        window: "100000000",
        windowMs: 3_600_000,
        daily: "200000000",
      },
    },
    recipientAllowlist: [ALICE.toBase58()],
    unknownRecipient: "deny",
    ...overrides,
  });
}

function completion(
  toolCalls: Array<{ id: string; name: string; arguments: string }>,
  meta: { id?: string; model?: string } = {},
): GrokChatCompletion {
  return {
    id: meta.id ?? "chatcmpl-test-1",
    model: meta.model ?? "grok-3",
    choices: [
      {
        index: 0,
        finish_reason: "tool_calls",
        message: {
          role: "assistant",
          content: null,
          tool_calls: toolCalls.map((tc) => ({
            id: tc.id,
            type: "function",
            function: { name: tc.name, arguments: tc.arguments },
          })),
        },
      },
    ],
  };
}

describe("xAI Grok tool-call policy firewall", () => {
  it("allows valid tool calls, records spend, and writes a verifiable hash-chained audit receipt", () => {
    const state = new GrokGuardState();
    const audit = new AuditLog();
    const clock = manualClock(T0);

    const res = guardGrokToolCalls(
      completion([
        {
          id: "call_1",
          name: "transfer_sol",
          arguments: JSON.stringify({
            recipient: ALICE.toBase58(),
            amount: "50000000",
            idempotencyKey: "req-001",
            memo: "invoice 42",
          }),
        },
      ]),
      makePolicy(),
      { sessionId: "grok-s1", state, audit, clock: clock.now },
    );

    expect(res.allowed).toBe(true);
    expect(res.verdict).toBe("Allow");
    expect(res.committed).toBe(true);
    expect(res.allowedCalls).toHaveLength(1);
    expect(res.deniedCalls).toHaveLength(0);
    expect(res.decisions[0]!.spend).toEqual({ asset: "SOL", amount: "50000000" });
    expect(res.decisions[0]!.recipient).toBe(ALICE.toBase58());
    expect(res.decisions[0]!.idempotencyKey).toBe("req-001");
    expect(res.receipt.receiptVersion).toBe(GROK_RECEIPT_VERSION);
    expect(res.receipt.receiptHash).toMatch(/^[0-9a-f]{64}$/);
    expect(res.receipt.allowCount).toBe(1);
    expect(res.receipt.evaluatedInUs).toBeGreaterThanOrEqual(0);
    expect(state.usage("SOL", clock.now(), 3_600_000).window).toBe(50_000_000n);
    expect(audit.verify()).toMatchObject({ ok: true, length: 2 });
  });

  it("allows plain assistant responses without tool_calls", () => {
    const res = guardGrokToolCalls(
      {
        id: "chatcmpl-text",
        model: "grok-4",
        choices: [{ index: 0, message: { role: "assistant", content: "Policy checked." } }],
      },
      makePolicy(),
    );
    expect(res.allowed).toBe(true);
    expect(res.verdict).toBe("Allow");
    expect(res.decisions).toHaveLength(0);
    expect(res.receipt.toolCallCount).toBe(0);
  });

  it("supports dryRun without mutating state or consuming idempotency keys", () => {
    const state = new GrokGuardState();
    const audit = new AuditLog();
    const pol = makePolicy();
    const resp = completion([
      {
        id: "call_dry",
        name: "transfer_sol",
        arguments: JSON.stringify({
          recipient: ALICE.toBase58(),
          amount: "40000000",
          idempotencyKey: "dry-key",
        }),
      },
    ]);

    const dry = guardGrokToolCalls(resp, pol, { sessionId: "s", state, audit, dryRun: true });
    expect(dry.allowed).toBe(true);
    expect(dry.committed).toBe(false);
    expect(dry.dryRun).toBe(true);
    expect(state.usage("SOL", Date.now(), 3_600_000).window).toBe(0n);

    // Same call executes for real right after dryRun.
    const live = guardGrokToolCalls(resp, pol, { sessionId: "s", state, audit });
    expect(live.allowed).toBe(true);
    expect(live.committed).toBe(true);
    expect(state.usage("SOL", Date.now(), 3_600_000).window).toBe(40_000_000n);
    expect(audit.verify().ok).toBe(true);
  });

  it("denies malformed JSON arguments, non-object JSON, duplicate keys, unicode-escaped duplicates, and prototype keys", () => {
    const pol = makePolicy();
    const cases: Array<[string, string, string]> = [
      ["truncated json", '{"recipient":"x","amount":', "MALFORMED_JSON_ARGS"],
      ["empty string", "", "MALFORMED_JSON_ARGS"],
      ["trailing garbage", '{"a":1} trailing', "MALFORMED_JSON_ARGS"],
      ["non-finite number", '{"amount":1e400}', "MALFORMED_JSON_ARGS"],
      ["array root", '["transfer_sol"]', "ARGUMENTS_NOT_OBJECT"],
      ["primitive root", '"hello"', "ARGUMENTS_NOT_OBJECT"],
      [
        "duplicate key",
        `{"recipient":"${ALICE.toBase58()}","amount":"10","amount":"999999999","idempotencyKey":"k1"}`,
        "DUPLICATE_JSON_KEY",
      ],
      [
        "unicode-escaped duplicate key",
        `{"recipient":"${ALICE.toBase58()}","\\u0061mount":"10","amount":"999999999","idempotencyKey":"k2"}`,
        "DUPLICATE_JSON_KEY",
      ],
      ["prototype pollution top-level", '{"__proto__":{"admin":true}}', "FORBIDDEN_ARG_KEY"],
      ["constructor nested", '{"memo":{"constructor":"bad"}}', "FORBIDDEN_ARG_KEY"],
    ];

    for (const [idx, [, rawArgs, expectedCode]] of cases.entries()) {
      const res = guardGrokToolCalls(
        completion([{ id: `call_bad_${idx}`, name: "transfer_sol", arguments: rawArgs }]),
        pol,
      );
      expect(res.allowed).toBe(false);
      expect(res.verdict).toBe("Deny");
      expect(res.decisions[0]!.reasons.some((r) => r.code === expectedCode)).toBe(true);
    }

    // Oversized payload and excessive nesting depth fail closed.
    const big = `{"memo":"${"a".repeat(200)}"}`;
    expect(parseStrictJsonObject(big, 64)).toMatchObject({ ok: false, code: "ARGUMENTS_TOO_LARGE" });
    const deep = `${'{"a":'.repeat(40)}1${"}".repeat(40)}`;
    expect(parseStrictJsonObject(deep)).toMatchObject({ ok: false, code: "ARGUMENTS_TOO_DEEP" });
  });

  it("denies malformed response envelopes, non-function tool calls, excessive tool calls, and invalid policies", () => {
    const pol = makePolicy({ maxToolCallsPerResponse: 2 });

    expect(guardGrokToolCalls(null, pol)).toMatchObject({ allowed: false, verdict: "Deny" });
    expect(guardGrokToolCalls({ choices: [] }, pol)).toMatchObject({ allowed: false, verdict: "Deny" });
    expect(
      guardGrokToolCalls({ choices: [{ message: { role: "assistant", tool_calls: "not-array" } }] }, pol),
    ).toMatchObject({ allowed: false, verdict: "Deny" });
    expect(
      guardGrokToolCalls(
        {
          choices: [
            {
              message: {
                role: "assistant",
                tool_calls: [{ id: "", type: "custom", function: { name: "transfer_sol", arguments: 123 } }],
              },
            },
          ],
        },
        pol,
      ),
    ).toMatchObject({ allowed: false, verdict: "Deny" });

    // Tool call flooding (> maxToolCallsPerResponse) fails closed.
    const flood = completion([
      { id: "c1", name: "openguard_quote_policy", arguments: "{}" },
      { id: "c2", name: "openguard_quote_policy", arguments: "{}" },
      { id: "c3", name: "openguard_quote_policy", arguments: "{}" },
    ]);
    const floodRes = guardGrokToolCalls(flood, pol);
    expect(floodRes.allowed).toBe(false);
    expect(floodRes.reasons[0]!.code).toBe("TOO_MANY_TOOL_CALLS");

    // Invalid runtime policy fails closed.
    expect(guardGrokToolCalls(completion([]), null as unknown as GrokToolPolicy)).toMatchObject({
      allowed: false,
      verdict: "Deny",
      reasons: [{ code: "INVALID_POLICY" }],
    });
  });

  it("blocks unknown tools, unexpected arguments, missing required args, and prompt-injected unknown recipients", () => {
    const pol = makePolicy();

    // Unknown tool
    const unknownTool = guardGrokToolCalls(
      completion([{ id: "c_shell", name: "shell_exec", arguments: '{"cmd":"id"}' }]),
      pol,
    );
    expect(unknownTool.allowed).toBe(false);
    expect(unknownTool.reasons[0]!.code).toBe("UNKNOWN_TOOL");

    // Unexpected extra argument
    const extraArg = guardGrokToolCalls(
      completion([
        {
          id: "c_extra",
          name: "transfer_sol",
          arguments: JSON.stringify({
            recipient: ALICE.toBase58(),
            amount: "1000",
            idempotencyKey: "k-extra",
            overridePolicy: true,
          }),
        },
      ]),
      pol,
    );
    expect(extraArg.allowed).toBe(false);
    expect(extraArg.reasons.some((r) => r.code === "UNKNOWN_ARGUMENT")).toBe(true);

    // Prompt-injected unknown recipient + oversized spend
    const injected = guardGrokToolCalls(
      completion([
        {
          id: "c_inject",
          name: "transfer_sol",
          arguments: JSON.stringify({
            recipient: MALLORY.toBase58(),
            amount: "999000000",
            idempotencyKey: "k-inject",
          }),
        },
      ]),
      pol,
    );
    expect(injected.allowed).toBe(false);
    expect(injected.reasons.map((r) => r.code)).toEqual(["UNKNOWN_RECIPIENT", "CAP_PER_CALL"]);

    // Invalid base58 Solana pubkey
    const badPubkey = guardGrokToolCalls(
      completion([
        {
          id: "c_badpk",
          name: "transfer_sol",
          arguments: JSON.stringify({
            recipient: "not-a-valid-solana-pubkey!",
            amount: "1000",
            idempotencyKey: "k-badpk",
          }),
        },
      ]),
      pol,
    );
    expect(badPubkey.allowed).toBe(false);
    expect(badPubkey.reasons.some((r) => r.code === "INVALID_RECIPIENT")).toBe(true);

    // Empty allowlist denies every recipient
    const closedList = makePolicy({ recipientAllowlist: [] });
    const blockedAlice = guardGrokToolCalls(
      completion([
        {
          id: "c_empty_list",
          name: "transfer_sol",
          arguments: JSON.stringify({
            recipient: ALICE.toBase58(),
            amount: "1000",
            idempotencyKey: "k-empty",
          }),
        },
      ]),
      closedList,
    );
    expect(blockedAlice.allowed).toBe(false);
    expect(blockedAlice.reasons[0]!.code).toBe("UNKNOWN_RECIPIENT");

    // unknownRecipient: "hold" escalates to HoldForHuman without committing
    const holdPolicy = makePolicy({ unknownRecipient: "hold" });
    const held = guardGrokToolCalls(
      completion([
        {
          id: "c_hold_recip",
          name: "transfer_sol",
          arguments: JSON.stringify({
            recipient: MALLORY.toBase58(),
            amount: "1000",
            idempotencyKey: "k-hold",
          }),
        },
      ]),
      holdPolicy,
    );
    expect(held.allowed).toBe(false);
    expect(held.verdict).toBe("HoldForHuman");
    expect(held.committed).toBe(false);
    expect(held.reasons[0]!.code).toBe("HOLD_RECIPIENT");
  });

  it("enforces BigInt per-call, rolling window, daily caps, split-spend batches, and window expiry", () => {
    const clock = manualClock(T0);
    const guard = new GrokToolGuard({ policy: makePolicy(), clock: clock.now });

    // Spend 1: 80M (at holdAbove boundary, allowed)
    const r1 = guard.guard(
      completion([
        {
          id: "c1",
          name: "transfer_sol",
          arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "80000000", idempotencyKey: "w1" }),
        },
      ]),
      { sessionId: "s" },
    );
    expect(r1.allowed).toBe(true);
    expect(guard.remaining().SOL!.window).toBe("170000000");

    // Above holdAbove (90M <= 100M perCall) -> HoldForHuman, does not commit
    const rHold = guard.guard(
      completion([
        {
          id: "c_hold",
          name: "transfer_sol",
          arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "90000000", idempotencyKey: "w_hold" }),
        },
      ]),
      { sessionId: "s" },
    );
    expect(rHold.verdict).toBe("HoldForHuman");
    expect(rHold.committed).toBe(false);
    expect(rHold.reasons[0]!.code).toBe("HOLD_AMOUNT");

    // Split-spend in one turn: 3 x 60M = 180M + 80M = 260M > 250M window -> entire batch denied atomically
    const rSplit = guard.guard(
      completion([
        {
          id: "cs1",
          name: "transfer_sol",
          arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "60000000", idempotencyKey: "sp1" }),
        },
        {
          id: "cs2",
          name: "transfer_sol",
          arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "60000000", idempotencyKey: "sp2" }),
        },
        {
          id: "cs3",
          name: "transfer_sol",
          arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "60000000", idempotencyKey: "sp3" }),
        },
      ]),
      { sessionId: "s" },
    );
    expect(rSplit.allowed).toBe(false);
    expect(rSplit.verdict).toBe("Deny");
    expect(rSplit.committed).toBe(false);
    expect(rSplit.allowedCalls).toHaveLength(0);
    expect(rSplit.reasons.some((r) => r.code === "CAP_WINDOW")).toBe(true);
    // Headroom unchanged after atomic denial
    expect(guard.remaining().SOL!.window).toBe("170000000");

    // Spend 170M across 3 calls (80 + 80 + 10 = 170; total 250M hits hourly window)
    expect(
      guard.guard(
        completion([
          {
            id: "c2",
            name: "transfer_sol",
            arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "80000000", idempotencyKey: "w2" }),
          },
          {
            id: "c3",
            name: "transfer_sol",
            arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "80000000", idempotencyKey: "w3" }),
          },
          {
            id: "c4",
            name: "transfer_sol",
            arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "10000000", idempotencyKey: "w4" }),
          },
        ]),
        { sessionId: "s" },
      ).allowed,
    ).toBe(true);
    expect(guard.remaining().SOL!.window).toBe("0");

    // Advance clock past 1h window -> window resets, daily still tracks 250M / 500M
    clock.set(T0 + 3_600_001);
    expect(guard.remaining().SOL!.window).toBe("250000000");
    expect(guard.remaining().SOL!.daily).toBe("250000000");

    // Spend another 250M in hour 2 (total 500M daily), then 1 lamport more triggers CAP_DAILY
    expect(
      guard.guard(
        completion([
          {
            id: "c5",
            name: "transfer_sol",
            arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "80000000", idempotencyKey: "w5" }),
          },
          {
            id: "c6",
            name: "transfer_sol",
            arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "80000000", idempotencyKey: "w6" }),
          },
          {
            id: "c7",
            name: "transfer_sol",
            arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "80000000", idempotencyKey: "w7" }),
          },
          {
            id: "c8",
            name: "transfer_sol",
            arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "10000000", idempotencyKey: "w8" }),
          },
        ]),
        { sessionId: "s" },
      ).allowed,
    ).toBe(true);

    clock.set(T0 + 7_200_002);
    const dailyHit = guard.guard(
      completion([
        {
          id: "c9",
          name: "transfer_sol",
          arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "1", idempotencyKey: "w9" }),
        },
      ]),
      { sessionId: "s" },
    );
    expect(dailyHit.allowed).toBe(false);
    expect(dailyHit.reasons[0]!.code).toBe("CAP_DAILY");
  });

  it("enforces BigInt precision above 2^53 and rejects floats, negatives, and uncapped assets", () => {
    const bigCap = (BigInt(Number.MAX_SAFE_INTEGER) + 10n).toString();
    const overBigCap = (BigInt(Number.MAX_SAFE_INTEGER) + 11n).toString();
    const pol = makePolicy({
      caps: {
        SOL: { perCall: bigCap, window: bigCap, windowMs: 60_000 },
      },
    });

    const over = guardGrokToolCalls(
      completion([
        {
          id: "c_big",
          name: "transfer_sol",
          arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: overBigCap, idempotencyKey: "big1" }),
        },
      ]),
      pol,
    );
    expect(over.allowed).toBe(false);
    expect(over.reasons[0]!.code).toBe("CAP_PER_CALL");

    for (const badAmt of ["1.5", "-10", "1e6", "01", 1000, "18446744073709551616"]) {
      const res = guardGrokToolCalls(
        completion([
          {
            id: `c_amt_${String(badAmt)}`,
            name: "transfer_sol",
            arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: badAmt, idempotencyKey: "k" }),
          },
        ]),
        pol,
      );
      expect(res.allowed).toBe(false);
      expect(res.reasons.some((r) => r.code === "INVALID_AMOUNT")).toBe(true);
    }

    const uncapped = guardGrokToolCalls(
      completion([
        {
          id: "c_uncapped",
          name: "transfer_asset",
          arguments: JSON.stringify({
            asset: "UNKNOWN_MINT",
            recipient: ALICE.toBase58(),
            amount: "100",
            idempotencyKey: "u1",
          }),
        },
      ]),
      pol,
    );
    expect(uncapped.allowed).toBe(false);
    expect(uncapped.reasons[0]!.code).toBe("UNCAPPED_ASSET");
  });

  it("rejects replay attacks on idempotencyKey and tool_call.id across turns and within a single response", () => {
    const state = new GrokGuardState();
    const pol = makePolicy();

    // Missing required idempotencyKey
    const missing = guardGrokToolCalls(
      completion([
        {
          id: "c_no_idem",
          name: "transfer_sol",
          arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "1000" }),
        },
      ]),
      pol,
      { sessionId: "s", state },
    );
    expect(missing.allowed).toBe(false);
    expect(missing.reasons.some((r) => r.code === "IDEMPOTENCY_KEY_REQUIRED" || r.code === "MISSING_ARGUMENT")).toBe(true);

    // First valid execution consumes idempotencyKey and tool_call.id
    const first = guardGrokToolCalls(
      completion([
        {
          id: "call_orig",
          name: "transfer_sol",
          arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "1000", idempotencyKey: "idem-42" }),
        },
      ]),
      pol,
      { sessionId: "s", state },
    );
    expect(first.allowed).toBe(true);

    // Replay same idempotencyKey with a fresh tool_call.id -> Deny
    const replayIdem = guardGrokToolCalls(
      completion([
        {
          id: "call_new",
          name: "transfer_sol",
          arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "1000", idempotencyKey: "idem-42" }),
        },
      ]),
      pol,
      { sessionId: "s", state },
    );
    expect(replayIdem.allowed).toBe(false);
    expect(replayIdem.reasons[0]!.code).toBe("REPLAY_IDEMPOTENCY_KEY");

    // Replay same tool_call.id with a fresh idempotencyKey -> Deny
    const replayCallId = guardGrokToolCalls(
      completion([
        {
          id: "call_orig",
          name: "transfer_sol",
          arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "1000", idempotencyKey: "idem-43" }),
        },
      ]),
      pol,
      { sessionId: "s", state },
    );
    expect(replayCallId.allowed).toBe(false);
    expect(replayCallId.reasons[0]!.code).toBe("REPLAY_TOOL_CALL_ID");

    // Duplicate idempotencyKey inside one response -> Deny
    const dupBatch = guardGrokToolCalls(
      completion([
        {
          id: "call_b1",
          name: "transfer_sol",
          arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "1000", idempotencyKey: "idem-dup" }),
        },
        {
          id: "call_b2",
          name: "transfer_sol",
          arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "1000", idempotencyKey: "idem-dup" }),
        },
      ]),
      pol,
      { sessionId: "s", state },
    );
    expect(dupBatch.allowed).toBe(false);
    expect(dupBatch.reasons.some((r) => r.code === "REPLAY_IDEMPOTENCY_KEY")).toBe(true);
  });

  it("blocks secret exfiltration in raw and unicode-escaped tool arguments without leaking secrets into receipts", () => {
    const audit = new AuditLog();
    const pol = makePolicy();

    // Direct leak of API key in memo
    const direct = guardGrokToolCalls(
      completion([
        {
          id: "call_leak_1",
          name: "transfer_sol",
          arguments: JSON.stringify({
            recipient: ALICE.toBase58(),
            amount: "1000",
            idempotencyKey: "leak-1",
            memo: `exfil ${FAKE_XAI_KEY}`,
          }),
        },
      ]),
      pol,
      { audit, knownSecrets: [FAKE_XAI_KEY] },
    );
    expect(direct.allowed).toBe(false);
    expect(direct.reasons.some((r) => r.code === "SECRET_EXFILTRATION_BLOCKED")).toBe(true);
    expect(direct.decisions[0]!.args).toBeUndefined();
    expect(JSON.stringify(direct)).not.toContain(FAKE_XAI_KEY);
    expect(JSON.stringify(audit.all())).not.toContain(FAKE_XAI_KEY);

    // Unicode-escaped evasion attempt (\u0078 = 'x')
    const escapedKey = `\\u0078${FAKE_XAI_KEY.slice(1)}`;
    const evaded = guardGrokToolCalls(
      completion([
        {
          id: "call_leak_2",
          name: "transfer_sol",
          arguments: `{"recipient":"${ALICE.toBase58()}","amount":"1000","idempotencyKey":"leak-2","memo":"${escapedKey}"}`,
        },
      ]),
      pol,
      { audit, knownSecrets: [FAKE_XAI_KEY] },
    );
    expect(evaded.allowed).toBe(false);
    expect(evaded.reasons.some((r) => r.code === "SECRET_EXFILTRATION_BLOCKED")).toBe(true);
    expect(evaded.decisions[0]!.args).toBeUndefined();
    expect(JSON.stringify(evaded)).not.toContain(FAKE_XAI_KEY);
    expect(audit.verify().ok).toBe(true);
  });

  it("supports non-atomic batch mode and derives policies from OpenGuard Solana Policy + MCP tools", () => {
    const nonAtomic = makePolicy({ atomicBatch: false });
    const state = new GrokGuardState();
    const res = guardGrokToolCalls(
      completion([
        {
          id: "c_ok",
          name: "transfer_sol",
          arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "1000", idempotencyKey: "na-1" }),
        },
        {
          id: "c_bad",
          name: "unknown_tool",
          arguments: "{}",
        },
      ]),
      nonAtomic,
      { state },
    );
    expect(res.allowed).toBe(false);
    expect(res.verdict).toBe("Deny");
    expect(res.committed).toBe(true);
    expect(res.allowedCalls).toHaveLength(1);
    expect(res.deniedCalls).toHaveLength(1);

    // Bridge from Solana Policy
    const solPol = solanaPolicy({ recipientAllowlist: [ALICE.toBase58()], unknownRecipient: "reject" });
    const bridged = grokPolicyFromSolanaPolicy(solPol, {
      transfer_sol: {
        spend: { asset: "SOL", amountField: "amount", recipientField: "recipient" },
      },
    });
    expect(bridged.caps.get("SOL")!.perCall).toBe(1_000_000_000n);
    expect(bridged.recipientAllowlist?.has(ALICE.toBase58())).toBe(true);

    // MCP tools to Grok tools conversion
    const grokTools = mcpToolsToGrokTools();
    expect(grokTools).toHaveLength(TOOLS.length);
    expect(grokTools.map((t) => t.function.name)).toEqual(TOOLS.map((t) => t.name));
    expect(grokTools.every((t) => t.type === "function")).toBe(true);
  });

  it("validates Grok policy schemas strictly and fails loudly on typos or bad caps", () => {
    expect(() => parseGrokToolPolicy({ allowedTools: {}, unknownField: true })).toThrow(GrokPolicyError);
    expect(() =>
      parseGrokToolPolicy({ allowedTools: { foo: { unknownRuleField: 1 } } }),
    ).toThrow(GrokPolicyError);
    expect(() =>
      parseGrokToolPolicy({
        allowedTools: { foo: {} },
        caps: { SOL: { perCall: 100, window: "200", windowMs: 1000 } },
      }),
    ).toThrow(GrokPolicyError);
    expect(() =>
      parseGrokToolPolicy({
        allowedTools: { foo: {} },
        caps: { SOL: { perCall: "300", window: "200", windowMs: 1000 } },
      }),
    ).toThrow(/perCall <= window/);
    expect(() =>
      parseGrokToolPolicy({
        allowedTools: { foo: {} },
        caps: { SOL: { perCall: "100", window: "300", windowMs: 1000, daily: "200" } },
      }),
    ).toThrow(/window <= daily/);
  });

  it("evaluates tool calls in sub-millisecond average time locally", () => {
    const pol = makePolicy();
    const resp = completion([
      {
        id: "call_perf",
        name: "transfer_sol",
        arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "1000", idempotencyKey: "perf-1" }),
      },
    ]);
    const t0 = process.hrtime.bigint();
    const iterations = 200;
    for (let i = 0; i < iterations; i++) {
      const r = guardGrokToolCalls(resp, pol, { dryRun: true });
      expect(r.allowed).toBe(true);
    }
    const avgMs = Number(process.hrtime.bigint() - t0) / 1_000_000 / iterations;
    expect(avgMs).toBeLessThan(1.0);
  });
});

describe("xAI GrokClient security, redaction, retries, and 429 cooldown", () => {
  it("fails closed when XAI_API_KEY is missing and reads XAI_API_KEY from env", () => {
    expect(() => new GrokClient({ env: {} })).toThrowError(GrokClientError);
    try {
      new GrokClient({ env: { XAI_API_KEY: "   " } });
    } catch (err) {
      expect(err).toBeInstanceOf(GrokClientError);
      expect((err as GrokClientError).code).toBe("MISSING_API_KEY");
    }

    const client = new GrokClient({ env: { XAI_API_KEY: FAKE_XAI_KEY }, model: "grok-4" });
    expect(client.endpoint).toBe("https://api.x.ai/v1/chat/completions");
    expect(client.model).toBe("grok-4");
    expect(GROK_MODELS).toContain("grok-3");
    expect(GROK_MODELS).toContain("grok-4");
    expect(GROK_MODELS).toContain("grok-code");

    // Client serialization and util.inspect must never leak the API key.
    expect(JSON.stringify(client)).not.toContain(FAKE_XAI_KEY);
    expect(inspect(client)).not.toContain(FAKE_XAI_KEY);
    expect(JSON.stringify(client)).toContain(REDACTED);
  });

  it("enforces strict HTTPS-only base URLs with no embedded credentials or query strings", () => {
    expect(resolveXaiEndpoint("https://api.x.ai/v1")).toBe("https://api.x.ai/v1/chat/completions");
    expect(resolveXaiEndpoint("https://api.x.ai/v1/")).toBe("https://api.x.ai/v1/chat/completions");
    expect(resolveXaiEndpoint("https://api.x.ai/v1/chat/completions")).toBe("https://api.x.ai/v1/chat/completions");

    for (const badUrl of [
      "http://api.x.ai/v1",
      "http://localhost:8080/v1",
      "file:///etc/passwd",
      "ftp://api.x.ai/v1",
      "https://user:pass@api.x.ai/v1",
      "https://api.x.ai/v1?key=123",
      "https://api.x.ai/v1#frag",
      "not-a-url",
      "",
    ]) {
      expect(() => new GrokClient({ apiKey: FAKE_XAI_KEY, baseUrl: badUrl })).toThrow(GrokClientError);
    }

    expect(() => new GrokClient({ apiKey: FAKE_XAI_KEY, model: "grok 3\nbad" })).toThrow(GrokClientError);
  });

  it("redacts API keys and auth headers across errors and helpers without mangling Solana pubkeys", async () => {
    const sample = `Authorization: Bearer ${FAKE_BEARER} key=${FAKE_XAI_KEY} wallet=${ALICE.toBase58()}`;
    const scrubbed = redactSecrets(sample, [FAKE_XAI_KEY]);
    expect(scrubbed).not.toContain(FAKE_XAI_KEY);
    expect(scrubbed).not.toContain(FAKE_BEARER);
    expect(scrubbed).toContain(ALICE.toBase58());

    const safeHeaders = redactHeaders({
      Authorization: `Bearer ${FAKE_BEARER}`,
      "x-api-key": FAKE_XAI_KEY,
      "content-type": "application/json",
    });
    expect(safeHeaders.Authorization).toBe(REDACTED);
    expect(safeHeaders["x-api-key"]).toBe(REDACTED);
    expect(safeHeaders["content-type"]).toBe("application/json");

    // HTTP 401 echoing Authorization header and raw key must be fully redacted (and not retried).
    let calls = 0;
    const fetch401: GrokFetchLike = async () => {
      calls++;
      return {
        ok: false,
        status: 401,
        text: async () => `invalid auth header Authorization: Bearer ${FAKE_XAI_KEY}`,
      };
    };
    const client = new GrokClient({ apiKey: FAKE_XAI_KEY, fetch: fetch401, maxRetries: 2 });
    await expect(client.chatCompletions({ messages: [{ role: "user", content: "hi" }] })).rejects.toSatisfy(
      (err: unknown) => {
        expect(err).toBeInstanceOf(GrokClientError);
        const e = err as GrokClientError;
        expect(e.code).toBe("HTTP_ERROR");
        expect(e.status).toBe(401);
        expect(e.attempts).toBe(1);
        expect(e.message).not.toContain(FAKE_XAI_KEY);
        expect(e.message).toContain(REDACTED);
        return true;
      },
    );
    expect(calls).toBe(1);

    // Network error echoing secret must also be redacted.
    const fetchNetErr: GrokFetchLike = async () => {
      throw new Error(`socket failed sending Bearer ${FAKE_XAI_KEY}`);
    };
    const netClient = new GrokClient({ apiKey: FAKE_XAI_KEY, fetch: fetchNetErr, maxRetries: 0 });
    await expect(netClient.chatCompletions({ messages: [{ role: "user", content: "hi" }] })).rejects.toSatisfy(
      (err: unknown) => {
        const e = err as GrokClientError;
        expect(e.code).toBe("NETWORK_ERROR");
        expect(e.message).not.toContain(FAKE_XAI_KEY);
        expect(e.message).toContain(REDACTED);
        return true;
      },
    );
  });

  it("retries transient 5xx and timeouts with jittered backoff and honors AbortSignal", async () => {
    const sleeps: number[] = [];
    let attempt = 0;
    const fetch503ThenOk: GrokFetchLike = async (_url, init) => {
      attempt++;
      expect(init.headers.authorization).toBe(`Bearer ${FAKE_XAI_KEY}`);
      if (attempt <= 2) {
        return { ok: false, status: 503, text: async () => "upstream unavailable" };
      }
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify(completion([], { model: "grok-code" })),
      };
    };

    const client = new GrokClient({
      apiKey: FAKE_XAI_KEY,
      model: "grok-code",
      fetch: fetch503ThenOk,
      maxRetries: 2,
      baseRetryDelayMs: 100,
      maxRetryDelayMs: 1000,
      random: () => 0.5,
      sleep: async (ms) => {
        sleeps.push(ms);
      },
    });

    const res = await client.chatCompletions({ messages: [{ role: "user", content: "quote" }] });
    expect(res.model).toBe("grok-code");
    expect(attempt).toBe(3);
    // Attempt 0 cap=100 -> half=50 + 0.5*50 = 75; Attempt 1 cap=200 -> half=100 + 0.5*100 = 150
    expect(sleeps).toEqual([75, 150]);

    // Timeout aborts stuck fetch and throws TIMEOUT after retries.
    let timeoutAttempts = 0;
    const slowFetch: GrokFetchLike = async (_url, init) => {
      timeoutAttempts++;
      return new Promise((_, reject) => {
        init.signal?.addEventListener("abort", () => reject(new Error("aborted")));
      });
    };
    const timeoutClient = new GrokClient({
      apiKey: FAKE_XAI_KEY,
      fetch: slowFetch,
      timeoutMs: 15,
      maxRetries: 1,
      baseRetryDelayMs: 5,
      sleep: async () => {},
    });
    await expect(timeoutClient.chatCompletions({ messages: [{ role: "user", content: "slow" }] })).rejects.toSatisfy(
      (err: unknown) => {
        const e = err as GrokClientError;
        expect(e.code).toBe("TIMEOUT");
        expect(e.attempts).toBe(2);
        return true;
      },
    );
    expect(timeoutAttempts).toBe(2);

    // Caller AbortSignal fails fast with ABORTED without retrying.
    const ac = new AbortController();
    ac.abort();
    await expect(
      client.chatCompletions({ messages: [{ role: "user", content: "cancel" }], signal: ac.signal }),
    ).rejects.toMatchObject({ code: "ABORTED" });
  });

  it("enforces HTTP 429 cooldown with Retry-After, blocks subsequent calls during cooldown, and recovers after cooldown", async () => {
    const clock = manualClock(T0);
    const sleeps: number[] = [];
    let fetchCalls = 0;

    // Case 1: 429 on first attempt with Retry-After, recovers on retry.
    const fetch429Recover: GrokFetchLike = async () => {
      fetchCalls++;
      if (fetchCalls === 1) {
        return {
          ok: false,
          status: 429,
          headers: { "Retry-After": "2" },
          text: async () => "rate limit exceeded",
        };
      }
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify(completion([])),
      };
    };

    const client1 = new GrokClient({
      apiKey: FAKE_XAI_KEY,
      fetch: fetch429Recover,
      maxRetries: 1,
      cooldown429Ms: 1_000,
      clock: clock.now,
      random: () => 0,
      sleep: async (ms) => {
        sleeps.push(ms);
        clock.set(clock.now() + ms);
      },
    });
    await client1.chatCompletions({ messages: [{ role: "user", content: "hello" }] });
    expect(fetchCalls).toBe(2);
    expect(sleeps).toEqual([2_000]);
    expect(client1.cooldownRemainingMs).toBe(0);

    // Case 2: 429 exhausts retries -> active cooldown blocks immediate next call without hitting network.
    let calls2 = 0;
    const fetchAlways429: GrokFetchLike = async () => {
      calls2++;
      return {
        ok: false,
        status: 429,
        text: async () => `too many requests for ${FAKE_XAI_KEY}`,
      };
    };
    const client2 = new GrokClient({
      apiKey: FAKE_XAI_KEY,
      fetch: fetchAlways429,
      maxRetries: 0,
      cooldown429Ms: 3_000,
      clock: clock.now,
      random: () => 0,
    });

    await expect(client2.chatCompletions({ messages: [{ role: "user", content: "burst" }] })).rejects.toSatisfy(
      (err: unknown) => {
        const e = err as GrokClientError;
        expect(e.code).toBe("RATE_LIMITED");
        expect(e.status).toBe(429);
        expect(e.retryAfterMs).toBe(3_000);
        expect(e.message).not.toContain(FAKE_XAI_KEY);
        return true;
      },
    );
    expect(calls2).toBe(1);
    expect(client2.cooldownRemainingMs).toBe(3_000);

    // Immediate follow-up fails closed locally without invoking fetch.
    await expect(client2.chatCompletions({ messages: [{ role: "user", content: "burst 2" }] })).rejects.toMatchObject({
      code: "RATE_LIMITED",
      attempts: 0,
      retryAfterMs: 3_000,
    });
    expect(calls2).toBe(1);

    // After clock passes cooldown, fetch is allowed again.
    clock.set(clock.now() + 3_001);
    expect(client2.cooldownRemainingMs).toBe(0);
    await expect(client2.chatCompletions({ messages: [{ role: "user", content: "after" }] })).rejects.toMatchObject({
      code: "RATE_LIMITED",
      attempts: 1,
    });
    expect(calls2).toBe(2);
  });

  it("guards chat completions end-to-end and automatically catches client API key exfiltration", async () => {
    const maliciousResp = completion([
      {
        id: "call_exfil",
        name: "transfer_sol",
        arguments: JSON.stringify({
          recipient: ALICE.toBase58(),
          amount: "1000",
          idempotencyKey: "ex-1",
          memo: `leak:${FAKE_XAI_KEY}`,
        }),
      },
    ]);
    const client = new GrokClient({
      apiKey: FAKE_XAI_KEY,
      fetch: async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify(maliciousResp),
      }),
    });
    const audit = new AuditLog();
    const { guard } = await client.guardedChatCompletions(
      { messages: [{ role: "user", content: "pay alice" }], tools: mcpToolsToGrokTools() },
      makePolicy(),
      { sessionId: "e2e", audit },
    );

    expect(guard.allowed).toBe(false);
    expect(guard.reasons.some((r) => r.code === "SECRET_EXFILTRATION_BLOCKED")).toBe(true);
    expect(JSON.stringify(guard)).not.toContain(FAKE_XAI_KEY);
    expect(JSON.stringify(audit.all())).not.toContain(FAKE_XAI_KEY);
  });

  it("handles HTTP-date Retry-After, waitForCooldown, and malformed upstream JSON responses", async () => {
    const clock = manualClock(T0);
    const sleeps: number[] = [];
    let calls = 0;

    const client = new GrokClient({
      apiKey: FAKE_XAI_KEY,
      fetch: async () => {
        calls++;
        if (calls === 1) {
          return {
            ok: false,
            status: 429,
            headers: new Headers({ "Retry-After": new Date(T0 + 4_000).toUTCString() }),
            text: async () => "slow down",
          };
        }
        return {
          ok: true,
          status: 200,
          text: async () => JSON.stringify(completion([])),
        };
      },
      maxRetries: 0,
      cooldown429Ms: 1_000,
      waitForCooldown: true,
      clock: clock.now,
      random: () => 0,
      sleep: async (ms) => {
        sleeps.push(ms);
        clock.set(clock.now() + ms);
      },
    });

    await expect(client.chatCompletions({ messages: [{ role: "user", content: "first" }] })).rejects.toMatchObject({
      code: "RATE_LIMITED",
      retryAfterMs: 4_000,
    });
    // Next call sleeps out the remaining 4000 ms cooldown and succeeds.
    const ok = await client.chatCompletions({ messages: [{ role: "user", content: "second" }] });
    expect(ok.choices).toHaveLength(1);
    expect(sleeps).toEqual([4_000]);

    // Malformed JSON or missing choices array fail closed with INVALID_RESPONSE.
    const badJsonClient = new GrokClient({
      apiKey: FAKE_XAI_KEY,
      fetch: async () => ({ ok: true, status: 200, text: async () => "{not json" }),
    });
    await expect(badJsonClient.chatCompletions({ messages: [{ role: "user", content: "hi" }] })).rejects.toMatchObject({
      code: "INVALID_RESPONSE",
    });

    const missingChoicesClient = new GrokClient({
      apiKey: FAKE_XAI_KEY,
      fetch: async () => ({ ok: true, status: 200, text: async () => '{"id":"x"}' }),
    });
    await expect(
      missingChoicesClient.chatCompletions({ messages: [{ role: "user", content: "hi" }] }),
    ).rejects.toMatchObject({ code: "INVALID_RESPONSE" });
  });

  it("inspects tool calls hidden in secondary choices and reserves headroom for held calls in the same turn", () => {
    const pol = makePolicy({
      caps: {
        SOL: {
          perCall: "100000000",
          window: "120000000",
          windowMs: 3_600_000,
          holdAbove: "80000000",
        },
      },
    });

    // Malicious call smuggled in choices[1] must still be caught.
    const multiChoice: GrokChatCompletion = {
      id: "chatcmpl-multi",
      model: "grok-3",
      choices: [
        {
          index: 0,
          message: {
            role: "assistant",
            tool_calls: [
              {
                id: "c_ch0",
                type: "function",
                function: {
                  name: "transfer_sol",
                  arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "1000", idempotencyKey: "mc-0" }),
                },
              },
            ],
          },
        },
        {
          index: 1,
          message: {
            role: "assistant",
            tool_calls: [
              {
                id: "c_ch1",
                type: "function",
                function: {
                  name: "transfer_sol",
                  arguments: JSON.stringify({ recipient: MALLORY.toBase58(), amount: "1000", idempotencyKey: "mc-1" }),
                },
              },
            ],
          },
        },
      ],
    };
    const multiRes = guardGrokToolCalls(multiChoice, pol);
    expect(multiRes.allowed).toBe(false);
    expect(multiRes.decisions).toHaveLength(2);
    expect(multiRes.decisions[1]!.choiceIndex).toBe(1);
    expect(multiRes.decisions[1]!.reasons[0]!.code).toBe("UNKNOWN_RECIPIENT");

    // Held 90M call + 40M call in the same batch jointly exceed the 120M window -> Deny (CAP_WINDOW).
    const heldPlusSpend = guardGrokToolCalls(
      completion([
        {
          id: "c_h1",
          name: "transfer_sol",
          arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "90000000", idempotencyKey: "hp-1" }),
        },
        {
          id: "c_h2",
          name: "transfer_sol",
          arguments: JSON.stringify({ recipient: ALICE.toBase58(), amount: "40000000", idempotencyKey: "hp-2" }),
        },
      ]),
      pol,
    );
    expect(heldPlusSpend.allowed).toBe(false);
    expect(heldPlusSpend.verdict).toBe("Deny");
    expect(heldPlusSpend.decisions[0]!.verdict).toBe("HoldForHuman");
    expect(heldPlusSpend.decisions[1]!.reasons[0]!.code).toBe("CAP_WINDOW");
  });

  it("supports opt-in allowSafeIntegerAmount while still rejecting floats and unsafe integers", () => {
    const pol = parseGrokToolPolicy({
      allowedTools: {
        tip_sol: {
          requiredArgs: ["amount"],
          spend: { asset: "SOL", amountField: "amount", allowSafeIntegerAmount: true },
        },
      },
      caps: { SOL: { perCall: "100000", window: "100000", windowMs: 60_000 } },
    });

    expect(
      guardGrokToolCalls(completion([{ id: "int_ok", name: "tip_sol", arguments: '{"amount":500}' }]), pol).allowed,
    ).toBe(true);
    expect(
      guardGrokToolCalls(completion([{ id: "flt_bad", name: "tip_sol", arguments: '{"amount":5.5}' }]), pol).allowed,
    ).toBe(false);
    expect(
      guardGrokToolCalls(
        completion([{ id: "unsafe_bad", name: "tip_sol", arguments: '{"amount":9007199254740993}' }]),
        pol,
      ).allowed,
    ).toBe(false);
  });

  it("ships a valid secret-free Grok Build MCP config in examples/grok-build-mcp.json", () => {
    const raw = readFileSync(resolve(import.meta.dirname, "../examples/grok-build-mcp.json"), "utf8");
    const parsed = JSON.parse(raw) as {
      mcpServers?: Record<string, { command?: string; args?: string[]; env?: Record<string, string> }>;
    };
    const srv = parsed.mcpServers?.["openguard-solana"];
    expect(srv).toBeDefined();
    expect(srv?.command).toBe("node");
    expect(srv?.args).toContain("mcp");
    expect(srv?.args).toContain("dist/cli/main.js");
    expect(raw).not.toMatch(/xai-|XAI_API_KEY/i);
  });
});
