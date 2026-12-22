# Threat Model

Scope: OpenGuard-Solana v0.1 (Milestone-1 preview). This covers what the firewall defends against, what it assumes, and what it does not cover yet.

## Assets

- SOL and SPL balances of the agent wallet.
- Authority over the agent's token accounts (owner, close authority, delegates).
- The integrity of the spend ledger and audit log.

## Trust assumptions

1. **The signer is separate and honest.** It signs only message bytes whose SHA-256 matches an `AutoApprove` (or human-approved) decision. If the agent can reach the key directly, no firewall helps.
2. **The policy file is written by the operator** and is not writable by the agent.
3. **The state directory is not writable by the agent.** An agent that can edit `state.json` can erase its spend history. `audit.jsonl` tampering is detectable, not preventable.
4. **RPC answers are honest** when lookup tables or simulation come from RPC. A lying RPC can hide a lookup-table key or fake simulation output. Use a node you trust; M2 adds multi-RPC cross-checks.
5. **Intent signing keys** belong to the orchestrator and are never given to the agent.

## Attacker

An LLM agent that has been prompt-injected (through a web page, token metadata, a memo, a tool result) and now builds transactions that serve the attacker. It can call every MCP tool, retry as often as it likes, and send arbitrary bytes.

## Threats and mitigations

| # | Threat | Mitigation | Test |
| --- | --- | --- | --- |
| T1 | Drain SOL to attacker in one large transfer | Per-tx cap, BigInt | `rejects a SOL drain above the per-tx cap` |
| T2 | Drain in many small transfers in one tx, or many txs | Per-tx sum, rolling 1h / 24h caps shared across sessions | `split across many small transfers`, `hourly cap`, `24h cap`, `shared across sessions` |
| T2a | Launder SOL as rent: agent pays for attacker-owned ATAs, attacker closes them | Rent for non-agent ATAs is SOL spend and an outflow to the owner: caps, allowlist, intent binding | `R1 P1-a` suite |
| T3 | Hand token account to attacker via `SetAuthority` | Always blocked | `SetAuthority hijack` (Token and Token-2022) |
| T4 | Sweep rent and balance with `CloseAccount` | Always blocked | `CloseAccount drain` |
| T5 | Unlimited delegate via `Approve`/`ApproveChecked` | `u64::MAX` blocked; others need listed delegate and a human; allowances count as spend (summed per tx, rolling caps, hold headroom, intent binding) | `unlimited ApproveChecked`, `Approve to a delegate that is not in policy`, `R1 P1-b` suite |
| T6 | Unknown program that CPIs into Token with the agent's accounts | Top-level program allowlist; CPI allowlist via simulation | `disguised unknown program`, `CPI into a program outside the allowlist` |
| T7 | Recipient hidden behind an address lookup table | Full ALT resolution before analysis; fail closed | `ALT` tests |
| T8 | Hand the wallet to another program with `System::Assign` | Blocked | `System Assign` |
| T9 | Durable nonce so a tx stays valid after review | `AdvanceNonceAccount` blocked | `durable-nonce` |
| T10 | Burn SOL through priority fees | `maxPriorityFeeLamports` | `priority fee` |
| T11 | Integer overflow or float rounding in amounts | BigInt end to end; decimal-string policy and intents | `u64::MAX`, `sum past 2^64`, `2^53 + 1` |
| T12 | Malformed bytes that confuse the parser | Strict decoder, exact lengths, fuzzing | `malformed wire bytes`, 2,000-case fuzz |
| T13 | Replay an approved tx or retry until something slips | Tx-hash and idempotency consumption; retry-storm limit | `replay`, `retry storm`, `idempotency key` |
| T14 | Race parallel requests past a cap | Check and commit in one synchronous section; pending holds reserve headroom | `parallel requests cannot jointly exceed the cap` |
| T15 | Forge, alter, or replay an intent | Ed25519 over JCS bytes, trusted signer list, monotonic nonce, TTL bounds | intent suite |
| T16 | Valid intent, different transaction | Binding of asset, recipient, max amount | `pays someone other than`, `pays more than`, `different asset` |
| T17 | Hidden outflow through Token-2022 hooks or fees | Extra accounts rejected statically; simulation outflow must not exceed decoded | `transfer-hook extra accounts`, `hidden outflow` |
| T18 | Agent approves its own hold | No MCP tool for approvals; CLI only | `exposes exactly the six proposal tools` |
| T19 | Agent keeps going after compromise is noticed | Session revocation rejects new requests and pending holds | `revoked session` |
| T20 | Rewrite history to hide a drain | Hash-chained audit log; corrupt log refuses to load | audit suite |
| T21 | Reset caps by restarting the process | State persisted with atomic rename and reloaded | `persists the ledger` |
| T22 | Opaque program changes state without moving balances | No simulation: reject. With simulation: always a human, even at zero delta | `R1 P1-c` suite |
| T23 | Spoof the clock to escape rolling windows | No time field on requests; clock only from `FirewallOptions.clock` | `ignores a caller-supplied now` |
| T24 | Policy tightened while a hold waits | `approveHold` re-checks per-tx, hourly and daily caps under current policy | `approveHold re-checks perTx` |
| T25 | Swapped or stale simulation | Full wire digest and 30-second deadline through hold approval | `pre-sign binding` |
| T26 | Unresponsive or inconsistent RPC providers | Per-endpoint deadline and configurable matching votes | `ordered RPC transport` |

## Out of scope for M1

- **Compromised signer or host.** If the attacker has the key or root on the box, the firewall is bypassed.
- **Opaque programs.** Swap routers and other undecoded programs are only cleared with simulation evidence and a human; without evidence they are rejected. The firewall can measure what leaves but not where it goes, and it cannot see state changes that move no balance.
- **Forged evidence.** The collector, clock, mint resolver and configured RPC quorum are trusted. SHA-256 binds the transaction bytes but cannot authenticate a provider or prevent chain state changes after simulation.
- **Token-2022 execution.** The seven mint checks in SPEC.md apply to decoded transfers, approvals and ATA creation. They cannot predict arbitrary CPI behavior.
- **Multi-process state.** The JSON store is safe for a single process. Running several firewall processes on one state directory can lose updates. M2 adds SQLite/Redis stores with locking.
- **Fees inside caps.** Base and priority fees are bounded per tx but not counted against SOL caps.
- **Denial of service.** An attacker who can call the firewall can fill the hold queue or trip retry-storm limits for its own session. That fails safe (nothing is approved) but can block legitimate work in that session.
- **Economic attacks** such as sandwiching a swap the human approved.

## Reporting

Please report vulnerabilities privately through GitHub security advisories on this repository rather than in a public issue.
