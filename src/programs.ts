// Program IDs the firewall understands natively. Anything else is "unknown"
// and rejected unless the operator opts it in through policy.extraPrograms.

export const SYSTEM_PROGRAM = "11111111111111111111111111111111";
export const TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
export const TOKEN_2022_PROGRAM = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
export const ASSOCIATED_TOKEN_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
export const MEMO_PROGRAM = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
export const MEMO_PROGRAM_V1 = "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo";
export const COMPUTE_BUDGET_PROGRAM = "ComputeBudget111111111111111111111111111111";
export const ADDRESS_LOOKUP_TABLE_PROGRAM = "AddressLookupTab1e1111111111111111111111111";

/** Programs with a built-in decoder. Order does not matter. */
export const CORE_PROGRAMS: ReadonlyMap<string, string> = new Map([
  [SYSTEM_PROGRAM, "system"],
  [TOKEN_PROGRAM, "spl-token"],
  [TOKEN_2022_PROGRAM, "spl-token-2022"],
  [ASSOCIATED_TOKEN_PROGRAM, "associated-token"],
  [MEMO_PROGRAM, "memo"],
  [MEMO_PROGRAM_V1, "memo-v1"],
  [COMPUTE_BUDGET_PROGRAM, "compute-budget"],
]);

export function isTokenProgram(programId: string): boolean {
  return programId === TOKEN_PROGRAM || programId === TOKEN_2022_PROGRAM;
}

/** The SOL pseudo-asset key used in caps and intents. */
export const SOL = "SOL";

export const U64_MAX = (1n << 64n) - 1n;
