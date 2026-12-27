# OpenGuard-Solana Specification (v0.1, Milestone-1 preview)

This document describes what the SDK does, in the order it does it. If the code and this document disagree, that is a bug; please open an issue.

## 1. Roles

- **Agent runtime.** Builds transactions, usually driven by an LLM. Untrusted.
- **Firewall.** This SDK. Decodes transactions and returns a verdict. Holds no keys.
- **Signer.** A separate process or device that holds the agent key. It must sign only message bytes the firewall approved.
- **Orchestrator.** Optional. A human or service that signs `OPENGUARD_SOL_INTENT_v1` statements.
- **Operator.** A human who writes policy and decides on held transactions through the CLI.

## 2. Verdicts

| Verdict | Meaning | State change (non-dry-run) |
| --- | --- | --- |
| `AutoApprove` | Within policy. | Spend recorded, tx hash consumed, intent nonce consumed. |
| `HoldForHuman` | Possibly fine, needs a person. | Hold created, tx hash consumed, intent nonce consumed, spend reserved against caps. |
| `Reject` | Outside policy or not understood. | Attempt counted for the retry-storm guard. Nothing else. |

Any exception inside `evaluate()` produces `Reject` with code `INTERNAL_ERROR`.

## 3. Evaluation pipeline

1. **Session.** A non-empty `sessionId` is required (`SESSION_REQUIRED`).
2. **Decode.** Strict wire decode (section 4). Failure: `MALFORMED_TX`.
3. **Local pre-RPC gates (zero outbound RPC calls).**
   - **Retry storm.** Attempts are counted per `sessionId` + (idempotency key or tx hash) inside `replayWindowMs`. Above `maxAttemptsPerWindow`: `RETRY_STORM`.
   - **Replay.** A tx hash or idempotency key that was already approved or held: `REPLAY`.
   - **Revocation.** Revoked session: `SESSION_REVOKED`.
   - **Signer check.** `agentWallet` must be a required static signer (`staticAccountKeys[0..numRequiredSignatures)`): `AGENT_NOT_SIGNER`.
4. **Resolve accounts.** Static keys, then every lookup's writable keys, then every lookup's read-only keys, in the runtime's order. Failure: `ALT_UNRESOLVED`.
5. **Instruction analysis & Token-2022 mint inspection** (section 5 & section 7). Failure: `TOKEN_2022_EXTENSION` / `TOKEN_2022_UNVERIFIED`.
6. **Post-await atomic re-check.** Re-verify `REPLAY` and `SESSION_REVOKED` synchronously after async RPC resolution before checking caps/committing state.
7. **Simulation** (section 7), if evidence is supplied and nothing was rejected yet.
8. **Intent** (section 6), if supplied or required.
9. **Recipient allowlist.** If configured and no valid intent is present, every outflow recipient must be listed. Otherwise `HOLD_RECIPIENT` or `UNKNOWN_RECIPIENT` depending on `unknownRecipient`.
10. **Caps** (section 8).
11. **Verdict.** Any reject reason wins. Otherwise any hold reason gives `HoldForHuman`. Otherwise `AutoApprove`.

Steps 6 to 11 run synchronously after all `await`s (ALT and mint resolution), so concurrent calls cannot interleave between the replay/revocation/cap checks and the ledger write.

`txHash` is the lowercase hex SHA-256 of the serialized message bytes (what the signer signs), not of the full transaction.

## 4. Wire format rules

- Total size at most 1232 bytes.
- compact-u16 values must be canonical and fit in 16 bits.
- Signature count must be non-zero and equal `numRequiredSignatures`.
- Only legacy and version 0 messages.
- Header invariants: at least one signer; fee payer writable; read-only counts within bounds.
- No duplicate static keys; no key loaded twice through lookup tables.
- Program ID indexes must reference static keys and must not be the fee payer.
- Every account index must be in range of static + loaded keys (max 256).
- No trailing bytes.

## 5. Instruction policy

Core programs and the instructions they may carry:

| Program | Allowed | Blocked (code) |
| --- | --- | --- |
| System | `Transfer`, `CreateAccount` (source must be the agent) | `Assign`, `AssignWithSeed` (`ASSIGN_OWNER`); everything else including `AdvanceNonceAccount` (`SYSTEM_INSTRUCTION_NOT_ALLOWED`) |
| SPL Token / Token-2022 | `Transfer`, `TransferChecked`, `Revoke`, `SyncNative`; `Approve`/`ApproveChecked` only as below | `SetAuthority` (`SET_AUTHORITY`), `CloseAccount` (`CLOSE_ACCOUNT`), everything else (`TOKEN_INSTRUCTION_NOT_ALLOWED`) |
| Associated Token | `Create`, `CreateIdempotent` (address must match derivation) | `RecoverNested` (`ATA_INSTRUCTION_NOT_ALLOWED`) |
| Memo (v1, v2) | UTF-8, at most 566 bytes | invalid UTF-8 (`INVALID_MEMO`) |
| Compute Budget | `SetComputeUnitLimit`, `SetComputeUnitPrice`, `RequestHeapFrame`, each at most once | others (`COMPUTE_BUDGET_NOT_ALLOWED`), duplicates (`DUPLICATE_COMPUTE_BUDGET`) |

Every decoder requires the exact data length and account count for the layout. A mismatch is `MALFORMED_INSTRUCTION`.

**Token transfers.** The authority must be `agentWallet` and the source must be the agent's associated token account for the mint and token program. For plain `Transfer` (no mint in the instruction) the mint is found by matching the source against the agent's ATA for each capped mint; no match is `UNRESOLVED_MINT`. Extra accounts (multisig signers or transfer-hook accounts) are rejected.

**Approvals.** `amount == u64::MAX` is always `UNLIMITED_APPROVE`. The owner must be the agent, the delegate must be in `approvalDelegates`, the mint must be capped, and the amount must not exceed `perTx`. A valid approval is always `HOLD_APPROVE`. The approved amount counts as spend of that mint in full: several approvals in one transaction are summed against `perTx`, the amount is checked against the rolling caps and reserves headroom while held, it is recorded on human approval, and the delegate is an outflow recipient for intent binding. The recipient allowlist does not apply to delegates; `approvalDelegates` is their allowlist.

**ATA rent.** When the agent pays for an ATA it owns, the rent is overhead (the agent can reclaim it), deduplicated per unique ATA address and zeroed for `CreateIdempotent` when an opaque program is present. When the agent pays for an ATA owned by anyone else, the 2,100,000-lamport rent allowance is deduplicated per unique ATA address and counted as SOL spend and an outflow to the ATA owner, so it is subject to SOL caps, the recipient allowlist and intent binding. A signed intent covers rent for the intent recipient's ATA of the intent mint, except that `CreateIdempotent` paired with an opaque program never grants a rent credit (since a 0-lamport no-op could otherwise mask opaque SOL drain).

**Unknown programs.** A program outside the core set and `extraPrograms` is `UNKNOWN_PROGRAM`. A program in `extraPrograms` is "opaque". Without simulation evidence it is `OPAQUE_REQUIRES_SIMULATION` (reject). With evidence it is always held (`HOLD_OPAQUE_PROGRAM`), even when simulation shows no balance change, because a state-only CPI (a protocol delegate, a withdraw authority) moves nothing yet. Observed outflow counts against caps.

**Priority fee.** `ceil(price_micro_lamports * units / 1e6)`, where `units` is the explicit limit or 200,000 per non-budget instruction, capped at 1,400,000. Above `maxPriorityFeeLamports`: `PRIORITY_FEE_TOO_HIGH`.

**Recipients.** For SOL the recipient is the `to` account. For SPL the recipient is the wallet whose ATA is the destination, recognised from an ATA-create instruction in the same transaction, the intent's recipient, the allowlist, or the agent itself. An unrecognised token account is reported as an unresolved recipient.

## 6. OPENGUARD_SOL_INTENT_v1

Fields (exactly these, no others): `version`, `kind`, `cluster`, `agent`, `sessionId`, `asset`, `recipient`, `maxAmount`, `nonce`, `notBefore`, `expiresAt`.

- `version` = `"OPENGUARD_SOL_INTENT_v1"`; `kind` = `"transfer"` (other kinds are reserved).
- `asset` is `"SOL"` or a mint; `agent` and `recipient` are base58 public keys.
- `maxAmount` and `nonce` are base-10 strings in u64 range with no leading zeros.
- `notBefore` < `expiresAt`, both integer Unix milliseconds.

**Signing bytes:** UTF-8 of `"openguard-solana:intent:v1\n"` followed by the RFC 8785 canonical form of the intent object. The envelope is `{ intent, signer, signature }` with base58 signer key and base58 64-byte Ed25519 signature.

**Verification:** schema, trusted signer (`intentSigners`), signature, cluster, agent, session, `notBefore <= now < expiresAt`, lifetime at most `maxIntentTtlMs`, and `nonce` strictly greater than the last nonce consumed for that signer.

**Binding:** every outflow must be of `asset`, go to `recipient`, and the total must not exceed `maxAmount`. Outflow seen only in simulation (no decoded destination) fails binding. Failures are `INTENT_BINDING`.

## 7. Simulation evidence

```ts
interface SimulationEvidence {
  transactionDigest: string;          // lowercase SHA-256 hex over the entire wire transaction
  simulatedAtMs: number;              // trusted collector start time, Unix milliseconds
  err: unknown;                       // null on success
  lamports?: { pre: string; post: string };      // agent wallet
  tokenBalances: { account; mint; owner; postOwner?; pre; post }[];
  invokedPrograms: string[];          // from innerInstructions
}
```

`collectSimulationEvidence()` builds this from `getMultipleAccounts` (pre-state) and `simulateTransaction` with `innerInstructions: true` and `accounts` (post-state). Rules:

- Malformed evidence (missing/invalid fields, duplicate `tokenBalances` accounts, opaque simulation missing `lamports`, invalid decimal strings): `SIM_MALFORMED`.
- Missing or mismatched digest triggers `SIM_TX_MISMATCH`. Replay checks still use the message hash.
- Missing, invalid, future or 30-second-old timestamps trigger `SIM_STALE`. The same deadline limits human review.
- `err != null`: `SIM_FAILED`.
- Any invoked program outside core + `extraPrograms`: `CPI_UNLISTED_PROGRAM`.
- Any CPI authority hijack on an agent account — agent wallet `agentOwner` change, agent token account `postOwner` change, `closed`, new `postCloseAuthority`, or any `postDelegate` / increased `postDelegatedAmount` not matching a decoded `spl_approve` bound to the exact `(sourceTokenAccount, delegate, <= amount)` (or `u64::MAX`): `SIM_AUTHORITY_CHANGE`.
- Outflow of an uncapped mint: `SIM_UNCAPPED_ASSET`.
- SOL outflow is measured net of base fee, priority fee, and 2,100,000 lamports per unique agent-owned ATA the agent pays rent for (zeroed for `CreateIdempotent` when paired with an opaque program). Rent for other owners' ATAs is deduplicated decoded SOL spend (section 5), not overhead.
- For fully decoded transactions, observed outflow above decoded outflow: `SIM_HIDDEN_OUTFLOW`.
- Single-endpoint `SolanaRpc` transport errors redact endpoint credentials, query parameters, path tokens, and `Bearer` tokens before rethrowing.

The effective spend per asset is the larger of decoded and observed.

### Token-2022 mint policy

The configured mint resolver must return a Token-2022-owned initialized mint for each transfer, approval and associated account creation. Missing data, malformed TLV records, duplicate types and unknown extensions trigger `TOKEN_2022_UNVERIFIED`. Active risks trigger `TOKEN_2022_EXTENSION`.

| Extension | Condition for acceptance |
| --- | --- |
| PermanentDelegate | No delegate |
| TransferHook | No authority or hook program |
| NonTransferable | Absent |
| TransferFeeConfig | Both authorities cleared and both basis-point rates zero |
| DefaultAccountState | Initialized |
| ConfidentialTransferMint | Absent |
| MintCloseAuthority | No authority |

## 8. Caps

For each asset with outflow, using rolling windows over all sessions of the agent:

- `amount > perTx`: `CAP_PER_TX`
- `used_1h + pending_holds + amount > hourly`: `CAP_HOURLY`
- `used_24h + pending_holds + amount > daily`: `CAP_DAILY`
- `amount > holdAbove`: `HOLD_AMOUNT`
- no cap entry for the asset: `UNCAPPED_ASSET`

When a human approves a hold, per-tx, hourly and daily caps are checked again with current usage and the current policy.

Signed holds expire at the earlier of the policy deadline and the intent deadline. Pending signed holds saved by older builds without an intent deadline expire on review and require fresh authorization.

The clock comes only from `FirewallOptions.clock`. `EvaluateRequest` has no time field, so a caller cannot move time forward to escape rolling windows.

## 9. Audit log

Entry: `{ seq, ts, prevHash, event, hash }`, with `hash = SHA-256(JCS({seq, ts, prevHash, event}))` and `prevHash` of entry 0 equal to 64 zeros. Events: `evaluate`, `evaluate.dry_run`, `hold.decision`, `session.revoke`. The file is JSONL; `AuditLog` refuses to open a file whose chain does not verify.

## 10. Policy file

See `examples/policy.devnet.json`. Unknown fields are an error. All amounts are decimal strings. Defaults: `cluster` devnet, `maxPriorityFeeLamports` 100000, `maxIntentTtlMs` 10 min, `replayWindowMs` 60 s, `maxAttemptsPerWindow` 5, `holdTtlMs` 15 min, `unknownRecipient` hold, `holdAbove` = `perTx`.
