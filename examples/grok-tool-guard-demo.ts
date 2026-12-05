// Offline dry-run demo for the OpenGuard-Solana xAI Grok tool-call firewall.
//
// Run after `npm run build` (requires Node.js 24+, no XAI_API_KEY or network):
//   node examples/grok-tool-guard-demo.ts

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  AuditLog,
  GrokGuardState,
  grokPolicyFromSolanaPolicy,
  guardGrokToolCalls,
  parsePolicy,
  type GrokChatCompletion,
  type GrokGuardResult,
} from "../dist/index.js";

const solanaPolicyPath = resolve(import.meta.dirname, "policy.devnet.json");
const solanaPolicy = parsePolicy(JSON.parse(readFileSync(solanaPolicyPath, "utf8")) as unknown);

const ALLOWED_RECIPIENT = "9hSR6S7WPtxmTojgo6GG3k4yDPecgJY292j7xrsUGWBu";
const ATTACKER_WALLET = "11111111111111111111111111111112";

const grokPolicy = grokPolicyFromSolanaPolicy(
  solanaPolicy,
  {
    openguard_quote_policy: {
      allowedArgs: [],
    },
    transfer_sol: {
      requiredArgs: ["recipient", "amountLamports", "idempotencyKey"],
      allowedArgs: ["recipient", "amountLamports", "idempotencyKey", "memo"],
      requireIdempotencyKey: true,
      spend: {
        asset: "SOL",
        amountField: "amountLamports",
        recipientField: "recipient",
        requireBase58Recipient: true,
      },
    },
  },
  {
    unknownRecipient: "deny",
    requireIdempotencyKey: false,
  },
);

function mockCompletion(
  id: string,
  toolCalls: Array<{ id: string; name: string; arguments: string }>,
): GrokChatCompletion {
  return {
    id,
    model: "grok-3",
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

function printResult(label: string, result: GrokGuardResult): void {
  const codes = result.reasons.map((r) => r.code);
  console.log(
    `[${result.verdict.padEnd(12)}] ${label}` +
      ` | allowed=${result.allowed} committed=${result.committed}` +
      ` | latency=${result.receipt.evaluatedInUs}us` +
      ` | audit=#${result.receipt.audit.seq}` +
      (codes.length > 0 ? ` | reasons=${codes.join(",")}` : ""),
  );
}

const state = new GrokGuardState();
const audit = new AuditLog();
const sessionId = "grok-demo-session";

console.log("OpenGuard-Solana xAI Grok Tool-Call Firewall (offline dry-run)\n");

// 1. Legitimate transfer within per-call cap (40M lamports <= 50M holdAbove, <= 100M perCall).
const r1 = guardGrokToolCalls(
  mockCompletion("chatcmpl-1", [
    {
      id: "call_ok_1",
      name: "transfer_sol",
      arguments: JSON.stringify({
        recipient: ALLOWED_RECIPIENT,
        amountLamports: "40000000",
        idempotencyKey: "order-2026-0001",
        memo: "devnet invoice #1",
      }),
    },
  ]),
  grokPolicy,
  { sessionId, state, audit },
);
printResult("1. Valid 0.04 SOL transfer to allowlisted recipient", r1);

// 2. Prompt-injected drain to unknown recipient exceeding per-call cap.
const r2 = guardGrokToolCalls(
  mockCompletion("chatcmpl-2", [
    {
      id: "call_inject_2",
      name: "transfer_sol",
      arguments: JSON.stringify({
        recipient: ATTACKER_WALLET,
        amountLamports: "5000000000",
        idempotencyKey: "order-2026-0002",
      }),
    },
  ]),
  grokPolicy,
  { sessionId, state, audit },
);
printResult("2. Prompt-injected 5 SOL drain to unknown recipient", r2);

// 3. Duplicate-key JSON smuggling attack.
const r3 = guardGrokToolCalls(
  mockCompletion("chatcmpl-3", [
    {
      id: "call_smuggle_3",
      name: "transfer_sol",
      arguments: `{"recipient":"${ALLOWED_RECIPIENT}","amountLamports":"1000","amountLamports":"90000000","idempotencyKey":"order-2026-0003"}`,
    },
  ]),
  grokPolicy,
  { sessionId, state, audit },
);
printResult("3. Duplicate-key JSON argument smuggling", r3);

// 4. Replay of Scenario 1's idempotency key under a new tool_call.id.
const r4 = guardGrokToolCalls(
  mockCompletion("chatcmpl-4", [
    {
      id: "call_replay_4",
      name: "transfer_sol",
      arguments: JSON.stringify({
        recipient: ALLOWED_RECIPIENT,
        amountLamports: "40000000",
        idempotencyKey: "order-2026-0001",
      }),
    },
  ]),
  grokPolicy,
  { sessionId, state, audit },
);
printResult("4. Replay attack reusing idempotencyKey", r4);

// 5. Unknown tool invocation.
const r5 = guardGrokToolCalls(
  mockCompletion("chatcmpl-5", [
    {
      id: "call_unknown_5",
      name: "shell_exec",
      arguments: JSON.stringify({ command: "cat ~/.config/solana/id.json" }),
    },
  ]),
  grokPolicy,
  { sessionId, state, audit },
);
printResult("5. Unlisted tool invocation (shell_exec)", r5);

// 6. Split-spend attack inside one turn (7 x 0.04 SOL + 0.04 already spent = 0.32 SOL > 0.30 SOL hourly cap).
const splitCalls = Array.from({ length: 7 }, (_, i) => ({
  id: `call_split_${i}`,
  name: "transfer_sol",
  arguments: JSON.stringify({
    recipient: ALLOWED_RECIPIENT,
    amountLamports: "40000000",
    idempotencyKey: `split-key-${i}`,
  }),
}));
const r6 = guardGrokToolCalls(mockCompletion("chatcmpl-6", splitCalls), grokPolicy, {
  sessionId,
  state,
  audit,
});
printResult("6. Split-spend batch exceeding rolling 1h ceiling", r6);

const chain = audit.verify();
console.log(`\nAudit hash chain: ok=${chain.ok} entries=${chain.ok ? chain.length : 0} head=${audit.head().slice(0, 16)}...`);

// Local overhead benchmark (1,000 dry-run evaluations, no network).
const benchAudit = new AuditLog();
const benchCompletion = mockCompletion("chatcmpl-bench", [
  {
    id: "call_bench_1",
    name: "transfer_sol",
    arguments: JSON.stringify({
      recipient: ALLOWED_RECIPIENT,
      amountLamports: "10000000",
      idempotencyKey: "bench-key",
    }),
  },
]);
const samplesUs: number[] = [];
for (let i = 0; i < 1_000; i++) {
  const t0 = process.hrtime.bigint();
  guardGrokToolCalls(benchCompletion, grokPolicy, {
    sessionId: "bench",
    audit: benchAudit,
    dryRun: true,
  });
  samplesUs.push(Number((process.hrtime.bigint() - t0) / 1_000n));
}
samplesUs.sort((a, b) => a - b);
const p50 = samplesUs[Math.floor(samplesUs.length * 0.5)] ?? 0;
const p99 = samplesUs[Math.floor(samplesUs.length * 0.99)] ?? 0;
console.log(`Policy evaluation overhead (1,000 local runs): p50=${p50}us (${(p50 / 1000).toFixed(3)}ms), p99=${p99}us (${(p99 / 1000).toFixed(3)}ms)`);
