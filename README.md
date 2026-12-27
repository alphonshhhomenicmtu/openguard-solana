# OpenGuard-Solana

A fail-closed transaction firewall for Solana AI agents. It sits between the agent and the signer, decodes every transaction the agent wants signed, and returns one of three verdicts: `AutoApprove`, `HoldForHuman`, or `Reject`.

> **Status: Milestone-1 preview (`v0.1.0-preview.1`).** This repository is the public preview of the core SDK described in our Solana Foundation grant proposal, *OpenGuard-Solana: Open-Source MCP Transaction Firewall, Per-Request Intent Signing & SPL Spend-Cap SDK for Solana AI Agents*. It is not audited and has not been run against mainnet. See [What is not done yet](#what-is-not-done-yet) before you rely on it.

## Why

Most agent setups hand the runtime a keypair or a signing callback and sign whatever transaction a tool builds. On Solana that leaves three gaps:

1. **Instruction smuggling.** A prompt-injected agent can append `SetAuthority`, `CloseAccount` or `ApproveChecked` to an otherwise normal transfer, or hide the real recipient behind an address lookup table.
2. **No intent binding.** Nothing ties the bytes being signed to what a human or orchestrator actually authorised: which mint, which recipient, how much, until when.
3. **No pre-sign balance check.** Simulating without comparing exact pre/post balances misses hidden outflows from Token-2022 hooks or opaque programs.

OpenGuard-Solana closes those gaps without ever touching a private key.

## What it does

| Check | Behaviour |
| --- | --- |
| Wire decoding | Own bounds-checked decoder for legacy and v0 messages. Truncated input, trailing bytes, bad compact-u16, duplicate keys, out-of-range indexes: `Reject`. |
| Lookup tables | Resolves every ALT key (static map or RPC). Missing, deactivated, short, or duplicate-loading tables: `Reject`. |
| Program allowlist | System, SPL Token, Token-2022, Associated Token, Memo, Compute Budget. Anything else is `Reject`, unless opted in through `extraPrograms`, in which case it needs simulation evidence and a human. |
| Instruction allowlist | Only known-safe instruction types pass. `SetAuthority`, `CloseAccount`, `Assign`, durable-nonce `AdvanceNonceAccount`, `MintTo`, transfer-hook extra accounts and unknown extensions are blocked. |
| Approvals | Unlimited (`u64::MAX`) delegation is always rejected. Bounded approvals to a listed delegate go to a human. |
| Spend caps | Per-transaction, rolling 1h and rolling 24h caps per asset (`SOL` or mint). All math is `BigInt`; amounts in policy files are decimal strings, never floats. Pending holds reserve headroom. |
| Signed intents | `OPENGUARD_SOL_INTENT_v1`: RFC 8785 canonical JSON, Ed25519 signature, monotonic nonce, time bounds. The transaction must match the intent's asset, recipient and maximum. |
| Simulation guard | Optional `simulateTransaction` evidence. Hidden outflow, CPI into an unlisted program, or an owner change on an agent token account: `Reject`. |
| Replay guard | A message hash or idempotency key is approved once. Retry storms past `maxAttemptsPerWindow` are rejected. |
| Hold queue | `HoldForHuman` items wait for a person. Caps are re-checked at approval time. Agents cannot approve their own holds: there is no MCP tool for it. |
| Audit log | Every decision is appended to a SHA-256 hash chain (`audit.jsonl`). Verification checks each entry and its links. Detecting tail truncation requires a separately trusted head. |

## Quick start

Requires Node.js 24.

```bash
npm ci
npm run typecheck
npm test
npm run build
```

The unsigned offline fixture sends 1,000,000 lamports to the example policy's allowlisted recipient. Expect `AutoApprove` with fresh state. Repeating the check with the same state triggers replay protection.

```bash
node dist/cli/main.js check \
  --policy examples/policy.devnet.json \
  --state .openguard \
  --session demo-1 \
  --tx @examples/tx.b64
```

For `check`, exit codes are `0` AutoApprove, `3` HoldForHuman, `1` Reject and `2` usage error. A successful `hold reject` exits with `0`. Other commands:

```bash
node dist/cli/main.js decode --tx @examples/tx.b64
node dist/cli/main.js hold list --policy examples/policy.devnet.json --state .openguard
node dist/cli/main.js hold approve <id> --policy examples/policy.devnet.json --state .openguard --approver alice
node dist/cli/main.js audit verify --state .openguard
```

## Library use

```ts
import { Firewall, parsePolicy, FirewallState, FileStore, AuditLog, RpcLookupResolver, SolanaRpc, rpcMintResolver } from "@openguard-solana/sdk";

const rpc = new SolanaRpc("https://api.devnet.solana.com");
const fw = new Firewall({
  policy: parsePolicy(JSON.parse(policyJson)),
  state: new FirewallState(new FileStore(".openguard/state.json")),
  audit: new AuditLog(".openguard/audit.jsonl"),
  lookupResolver: new RpcLookupResolver(rpc),
  mintResolver: rpcMintResolver(rpc),
});

const decision = await fw.evaluate({ tx: txBase64, sessionId: "agent-42", intent: signedIntent });
if (decision.verdict === "AutoApprove") {
  // hand the same bytes to your signer
}
```

The firewall never signs. Your signer should only sign bytes whose message hash matches an `AutoApprove` decision (`decision.txHash` is the SHA-256 of the serialized message).

## MCP server

`node dist/cli/main.js mcp --policy <file> --state <dir>` starts a stdio MCP server (newline-delimited JSON-RPC 2.0). It exposes the six tools named in the proposal:

| Tool | Purpose |
| --- | --- |
| `openguard_quote_policy` | Allowed programs, caps, remaining rolling headroom |
| `openguard_verify_intent` | Check a signed intent without consuming its nonce |
| `openguard_simulate_tx` | Dry-run verdict, no state change |
| `openguard_execute_spl` | Real evaluation: records spend and marks the tx hash used. Does **not** sign. |
| `openguard_revoke_session` | Kill a session and its pending holds |
| `openguard_audit_receipt` | One audit entry plus a full chain verification |

A sample client config is in [`examples/mcp.json`](examples/mcp.json). SSE transport and the signer adapter are Milestone 2.

## Using with xAI Grok (Grok API, Grok Build & Grok Bot)

OpenGuard-Solana works with xAI Grok in two ways, with zero extra runtime dependencies:

1. **Grok Build, Grok Bot, and terminal MCP agents**: register the stdio MCP server with [`examples/grok-build-mcp.json`](examples/grok-build-mcp.json):

```json
{
  "mcpServers": {
    "openguard-solana": {
      "command": "node",
      "args": [
        "dist/cli/main.js",
        "mcp",
        "--policy",
        "examples/policy.devnet.json",
        "--state",
        ".openguard",
        "--rpc",
        "https://api.devnet.solana.com"
      ],
      "env": {
        "NODE_ENV": "production"
      }
    }
  }
}
```

The MCP server never receives `XAI_API_KEY` or a Solana private key.

2. **Direct xAI Grok API middleware (`GrokClient` + `guardGrokToolCalls`)**: wrap calls to `https://api.x.ai/v1/chat/completions` (`grok-3`, `grok-4`, `grok-code`, or any snapshot ID) and run every returned `tool_calls` entry through the fail-closed policy guard before dispatch:

```ts
import {
  AuditLog,
  GrokClient,
  GrokGuardState,
  grokPolicyFromSolanaPolicy,
  guardGrokToolCalls,
  mcpToolsToGrokTools,
  parsePolicy,
} from "@openguard-solana/sdk";

// Reads XAI_API_KEY from process.env; rejects non-HTTPS baseUrl; redacts keys on error.
const client = new GrokClient({ model: "grok-3" });
const state = new GrokGuardState();
const audit = new AuditLog(".openguard/grok-audit.jsonl");

const grokPolicy = grokPolicyFromSolanaPolicy(parsePolicy(JSON.parse(policyJson)), {
  openguard_quote_policy: { allowedArgs: [] },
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
});

const completion = await client.chatCompletions({
  messages: [{ role: "user", content: "Send 0.04 SOL to the allowlisted merchant." }],
  tools: [
    ...mcpToolsToGrokTools(),
    {
      type: "function",
      function: {
        name: "transfer_sol",
        description: "Build a SOL transfer for OpenGuard policy evaluation.",
        parameters: {
          type: "object",
          properties: {
            recipient: { type: "string" },
            amountLamports: { type: "string" },
            idempotencyKey: { type: "string" },
            memo: { type: "string" },
          },
          required: ["recipient", "amountLamports", "idempotencyKey"],
        },
      },
    },
  ],
});

const guard = guardGrokToolCalls(completion, grokPolicy, {
  sessionId: "grok-agent-1",
  state,
  audit,
});

if (!guard.allowed) {
  // Blocked atomically; inspect guard.reasons and guard.receipt (SHA-256 hash-chained).
}
```

What the adapter checks before any tool runs:

- **Transport hardening (`GrokClient`):** HTTPS-only base URLs (no `http://`, no embedded credentials or query strings), per-attempt `AbortController` timeouts, jittered backoff on `5xx`/network faults, `429` cooldown honoring `Retry-After`, and full API key / `Authorization` header redaction in errors, `JSON.stringify`, and `util.inspect`.
- **Fail-closed tool-call guard (`guardGrokToolCalls`):** strict RFC 8259 JSON parsing (blocks malformed JSON, non-object roots, duplicate or `\uXXXX`-escaped duplicate keys, `__proto__`/`constructor`/`prototype`, oversized payloads, and deep nesting), explicit tool and argument allowlists, base58 recipient allowlists, `BigInt` per-call / rolling-window / daily ceilings (including split-spend across calls in one turn), replay blocking on `idempotencyKey` and `tool_call.id`, secret-exfiltration blocking, and canonical SHA-256 receipts appended to `AuditLog`.
- **Sub-millisecond median overhead:** `guardGrokToolCalls` is synchronous and local (no network round-trip). Running 1,000 dry-run evaluations in the offline demo below measures roughly `0.05 ms` p50 (`< 5 ms` p99) on Apple Silicon Node 24.

Reproducible offline verification (no `XAI_API_KEY` or network required):

```bash
npm run build
npx tsc --noEmit
npm test
node examples/grok-tool-guard-demo.ts
```

## Signed intents

An orchestrator signs `"openguard-solana:intent:v1\n" + JCS(intent)` with its own Ed25519 key:

```json
{
  "version": "OPENGUARD_SOL_INTENT_v1",
  "kind": "transfer",
  "cluster": "devnet",
  "agent": "<agent wallet>",
  "sessionId": "agent-42",
  "asset": "SOL",
  "recipient": "<recipient wallet>",
  "maxAmount": "250000000",
  "nonce": "17",
  "notBefore": 1796040000000,
  "expiresAt": 1796040300000
}
```

The SDK exports `intentSigningBytes()` and `verifySignedIntent()`. It has no signing helper on purpose. Full rules are in [SPEC.md](SPEC.md).

## Tests

Run `npm test` to discover only the project's `test/` directory. The eleven suites contain 294 core and red-team security tests and 23 Grok adapter tests (317 total), including Token-2022 mint TLV guards, simulation-to-wire binding, CPI delegate/authority escalation defenses, pre-auth RPC gating, RPC credential redaction, and RPC failover/quorum checks. The core count includes separately reported cases from two previously grouped corpora. The fixtures use the reference `@solana/web3.js` and `@solana/spl-token` encoders (dev dependencies only). Adversarial fixtures include:

- SOL drain over cap, and the same drain split into 12 small transfers
- `SetAuthority` hijack smuggled after a legitimate transfer (Token and Token-2022)
- `CloseAccount` drain to the attacker
- Unknown program receiving the Token program for a CPI
- Unlimited `ApproveChecked`, and `Approve` to an unlisted delegate
- Several bounded approvals summed past the per-tx cap, and an approval piggybacked on an unrelated intent
- SOL laundered as rent for attacker-owned ATAs (per-tx, hourly, allowlist, intent)
- Opaque program with no simulation, and with a zero-delta simulation
- A caller-supplied clock, and a hold approved after policy was tightened
- Retry storm, tx replay, idempotency-key reuse
- `u64::MAX` transfers, a sum past 2^64, and a cap that a `Number` would round past (2^53 + 1)
- Durable nonce, `System::Assign`, priority-fee burn, duplicate compute budget
- Unresolvable, short, and duplicate-loading lookup tables
- Hidden simulation outflow, CPI to an unlisted program, owner/close-authority change, and CPI delegate escalation (amount escalation to `u64::MAX` or cross-account delegate hijack)
- Repeated non-agent `CreateIdempotent` ATA SOL-drain intent-binding bypasses under opaque programs, pre-auth RPC call amplification on revoked/replayed/throttled/non-agent transactions, and single-endpoint RPC error URL/credential redaction
- 2,000 mutated byte strings through the decoder
- 20 parallel requests racing the hourly cap (exactly 5 approved)
- xAI Grok tool-call attacks: duplicate and unicode-escaped JSON keys, prototype keys, prompt-injected spend/recipient overrides, split-spend batches, idempotency/`tool_call.id` replays, secret exfiltration, non-HTTPS endpoints, `429` cooldown enforcement, and error redaction

The original 15 cases require rejection. The nine R1 cases require six rejections and three human reviews. The M1 matrix adds 28 permitted transactions and 12 expected rejections across legacy and v0 messages. These results describe the fixtures only.

## Pre-sign checks

Use `collectSimulationEvidence` in a trusted process with the policy wallet and the resolved accounts of the exact transaction. Pass its result as `simulation` to `evaluate`. The firewall compares SHA-256 over all wire bytes, including signature slots, and expires evidence and related holds after 30 seconds. The digest detects mismatched transactions. Anyone who can fabricate evidence can also compute a digest, so keep untrusted clients away from the evidence input.

For ordered failover, pass `new SolanaRpc([primary, backup, third], fetch, { timeoutMs: 2000, quorum: 2 })`. Each endpoint gets one attempt. Two canonical JSON results must match, including context slots. Use independent providers. Different slots can prevent agreement. Defaults are 5 seconds per endpoint and one vote.

## What is not done yet

Honest list, so nobody mistakes the preview for the finished product:

- **Not audited.** Do not put real funds behind it yet.
- **No live network runs.** RPC helpers are tested against a mocked transport only. Devnet and mainnet-beta verification bundles are Milestone 2.
- **Token-2022** mint inspection covers transfers, approvals and ATA creation. Unknown extensions and missing mint data block these operations. The CLI uses `--rpc` for mint reads. See SPEC.md for the seven extension policies.
- **Multisig token authorities** are rejected.
- **Opaque programs** such as swap routers can only be cleared through simulation evidence plus a human, because M1 cannot see where their funds go.
- **Persistence** is a single JSON file with atomic rename. It is safe for one process. SQLite/Redis stores with cross-process locking are Milestone 2.
- **Network fees** (base fee and priority fee) are bounded per transaction by `maxPriorityFeeLamports` but are not counted against the SOL spend caps.

## Repository layout

```
src/
  wire.ts          legacy + v0 transaction decoder
  alt.ts           lookup table parsing and resolution
  decoders/        System, Token, Token-2022, ATA, Memo, Compute Budget
  pda.ts           PDA / ATA derivation (pure BigInt curve check)
  intent.ts        OPENGUARD_SOL_INTENT_v1 verification
  jcs.ts           RFC 8785 canonical JSON
  policy.ts        policy parsing and validation
  state.ts         spend ledger, replay guard, nonces, holds
  simulation.ts    balance-delta guard and RPC helpers
  firewall.ts      the evaluation pipeline
  audit.ts         hash-chained audit log
  grok-adapter.ts  xAI Grok API client and fail-closed tool-call firewall
  mcp/server.ts    stdio MCP server
  cli/main.ts      CLI
examples/          devnet policy, MCP configs (incl. Grok Build), offline Grok demo
test/              Vitest suites and fixtures
docs/ci.example.yml
```

## License

Apache-2.0. See [LICENSE](LICENSE).
