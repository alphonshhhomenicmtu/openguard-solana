// Instruction decoders for the core program set.
//
// Each decoder turns one compiled instruction into exactly one Action. The
// rule is strict: data length must match the instruction layout exactly and
// the account list must have the expected shape. Anything a decoder does not
// positively recognise becomes a "blocked" action, which the firewall rejects.

import {
  ASSOCIATED_TOKEN_PROGRAM,
  COMPUTE_BUDGET_PROGRAM,
  MEMO_PROGRAM,
  MEMO_PROGRAM_V1,
  SYSTEM_PROGRAM,
  TOKEN_2022_PROGRAM,
  TOKEN_PROGRAM,
} from "../programs.js";
import type { ResolvedAccount } from "../alt.js";
import { encodeBase58 } from "../base58.js";

export type BlockCode =
  | "SET_AUTHORITY"
  | "CLOSE_ACCOUNT"
  | "APPROVE"
  | "UNLIMITED_APPROVE"
  | "ASSIGN_OWNER"
  | "SYSTEM_INSTRUCTION_NOT_ALLOWED"
  | "TOKEN_INSTRUCTION_NOT_ALLOWED"
  | "ATA_INSTRUCTION_NOT_ALLOWED"
  | "COMPUTE_BUDGET_NOT_ALLOWED"
  | "MALFORMED_INSTRUCTION"
  | "INVALID_MEMO";

export type Action =
  | { kind: "sol_transfer"; from: string; to: string; lamports: bigint }
  | { kind: "create_account"; from: string; newAccount: string; lamports: bigint; owner: string }
  | {
      kind: "spl_transfer";
      program: string;
      source: string;
      destination: string;
      authority: string;
      mint: string | undefined;
      amount: bigint;
      decimals: number | undefined;
    }
  | {
      kind: "spl_approve";
      program: string;
      source: string;
      delegate: string;
      owner: string;
      mint: string | undefined;
      amount: bigint;
    }
  | { kind: "spl_revoke"; program: string; source: string; owner: string }
  | { kind: "spl_sync_native"; program: string; account: string }
  | {
      kind: "ata_create";
      payer: string;
      ata: string;
      owner: string;
      mint: string;
      tokenProgram: string;
      idempotent: boolean;
    }
  | { kind: "memo"; text: string }
  | { kind: "compute_unit_limit"; units: number }
  | { kind: "compute_unit_price"; microLamports: bigint }
  | { kind: "heap_frame"; bytes: number }
  | { kind: "opaque"; program: string }
  | { kind: "blocked"; program: string; code: BlockCode; detail: string };

export interface InstructionView {
  programId: string;
  accounts: ResolvedAccount[];
  data: Uint8Array;
}

function blocked(program: string, code: BlockCode, detail: string): Action {
  return { kind: "blocked", program, code, detail };
}

function u32(data: Uint8Array, off: number): number {
  return new DataView(data.buffer, data.byteOffset, data.byteLength).getUint32(off, true);
}

function u64(data: Uint8Array, off: number): bigint {
  return new DataView(data.buffer, data.byteOffset, data.byteLength).getBigUint64(off, true);
}

function key(ix: InstructionView, i: number): string | undefined {
  return ix.accounts[i]?.address;
}

// ---------------------------------------------------------------- System

const SYSTEM_NAMES: Record<number, string> = {
  0: "CreateAccount",
  1: "Assign",
  2: "Transfer",
  3: "CreateAccountWithSeed",
  4: "AdvanceNonceAccount",
  5: "WithdrawNonceAccount",
  6: "InitializeNonceAccount",
  7: "AuthorizeNonceAccount",
  8: "Allocate",
  9: "AllocateWithSeed",
  10: "AssignWithSeed",
  11: "TransferWithSeed",
  12: "UpgradeNonceAccount",
};

export function decodeSystem(ix: InstructionView): Action {
  const p = SYSTEM_PROGRAM;
  if (ix.data.length < 4) return blocked(p, "MALFORMED_INSTRUCTION", "system data shorter than 4 bytes");
  const tag = u32(ix.data, 0);
  switch (tag) {
    case 2: {
      if (ix.data.length !== 12) return blocked(p, "MALFORMED_INSTRUCTION", "Transfer data must be 12 bytes");
      const from = key(ix, 0);
      const to = key(ix, 1);
      if (!from || !to || ix.accounts.length !== 2) {
        return blocked(p, "MALFORMED_INSTRUCTION", "Transfer needs exactly 2 accounts");
      }
      return { kind: "sol_transfer", from, to, lamports: u64(ix.data, 4) };
    }
    case 0: {
      if (ix.data.length !== 52) {
        return blocked(p, "MALFORMED_INSTRUCTION", "CreateAccount data must be 52 bytes");
      }
      const from = key(ix, 0);
      const newAccount = key(ix, 1);
      if (!from || !newAccount || ix.accounts.length !== 2) {
        return blocked(p, "MALFORMED_INSTRUCTION", "CreateAccount needs exactly 2 accounts");
      }
      const owner = encodeBase58(ix.data.subarray(20, 52));
      return { kind: "create_account", from, newAccount, lamports: u64(ix.data, 4), owner };
    }
    case 1:
    case 10:
      return blocked(p, "ASSIGN_OWNER", `${SYSTEM_NAMES[tag]} would hand account ownership to another program`);
    default:
      return blocked(
        p,
        "SYSTEM_INSTRUCTION_NOT_ALLOWED",
        `${SYSTEM_NAMES[tag] ?? `unknown system instruction ${tag}`} is not allowed`,
      );
  }
}

// ---------------------------------------------------------------- SPL Token / Token-2022

const TOKEN_NAMES: Record<number, string> = {
  0: "InitializeMint",
  1: "InitializeAccount",
  2: "InitializeMultisig",
  3: "Transfer",
  4: "Approve",
  5: "Revoke",
  6: "SetAuthority",
  7: "MintTo",
  8: "Burn",
  9: "CloseAccount",
  10: "FreezeAccount",
  11: "ThawAccount",
  12: "TransferChecked",
  13: "ApproveChecked",
  14: "MintToChecked",
  15: "BurnChecked",
  16: "InitializeAccount2",
  17: "SyncNative",
  18: "InitializeAccount3",
};

export function decodeToken(ix: InstructionView): Action {
  const p = ix.programId;
  if (ix.data.length < 1) return blocked(p, "MALFORMED_INSTRUCTION", "token instruction has no data");
  const tag = ix.data[0]!;
  const name = TOKEN_NAMES[tag] ?? `extension or unknown instruction ${tag}`;
  switch (tag) {
    case 3: {
      if (ix.data.length !== 9) return blocked(p, "MALFORMED_INSTRUCTION", "Transfer data must be 9 bytes");
      const [source, destination, authority] = [key(ix, 0), key(ix, 1), key(ix, 2)];
      if (!source || !destination || !authority) {
        return blocked(p, "MALFORMED_INSTRUCTION", "Transfer needs source, destination, authority");
      }
      if (ix.accounts.length !== 3) {
        return blocked(p, "TOKEN_INSTRUCTION_NOT_ALLOWED", "multisig token authorities are not supported");
      }
      return {
        kind: "spl_transfer",
        program: p,
        source,
        destination,
        authority,
        mint: undefined,
        amount: u64(ix.data, 1),
        decimals: undefined,
      };
    }
    case 12: {
      if (ix.data.length !== 10) {
        return blocked(p, "MALFORMED_INSTRUCTION", "TransferChecked data must be 10 bytes");
      }
      const [source, mint, destination, authority] = [key(ix, 0), key(ix, 1), key(ix, 2), key(ix, 3)];
      if (!source || !mint || !destination || !authority) {
        return blocked(p, "MALFORMED_INSTRUCTION", "TransferChecked needs 4 accounts");
      }
      if (ix.accounts.length !== 4) {
        // Token-2022 transfer hooks append extra accounts. M1 refuses them.
        return blocked(
          p,
          "TOKEN_INSTRUCTION_NOT_ALLOWED",
          "TransferChecked with extra accounts (multisig or transfer hook) is not supported",
        );
      }
      return {
        kind: "spl_transfer",
        program: p,
        source,
        destination,
        authority,
        mint,
        amount: u64(ix.data, 1),
        decimals: ix.data[9]!,
      };
    }
    case 4:
    case 13: {
      const checked = tag === 13;
      const expectedAccounts = checked ? 4 : 3;
      if (ix.data.length !== (checked ? 10 : 9)) {
        return blocked(p, "MALFORMED_INSTRUCTION", `${name} data has the wrong length`);
      }
      const amount = u64(ix.data, 1);
      const source = key(ix, 0);
      const mint = checked ? key(ix, 1) : undefined;
      const delegate = key(ix, checked ? 2 : 1);
      const owner = key(ix, checked ? 3 : 2);
      if (!source || !delegate || !owner || (checked && !mint)) {
        return blocked(p, "MALFORMED_INSTRUCTION", `${name} is missing accounts`);
      }
      if (ix.accounts.length !== expectedAccounts) {
        return blocked(p, "TOKEN_INSTRUCTION_NOT_ALLOWED", `${name} with extra accounts (multisig) is not supported`);
      }
      return { kind: "spl_approve", program: p, source, delegate, owner, mint, amount };
    }
    case 5: {
      const [source, owner] = [key(ix, 0), key(ix, 1)];
      if (ix.data.length !== 1 || !source || !owner) {
        return blocked(p, "MALFORMED_INSTRUCTION", "Revoke is malformed");
      }
      if (ix.accounts.length !== 2) {
        return blocked(p, "TOKEN_INSTRUCTION_NOT_ALLOWED", "Revoke with extra accounts (multisig) is not supported");
      }
      return { kind: "spl_revoke", program: p, source, owner };
    }
    case 17: {
      const account = key(ix, 0);
      if (ix.data.length !== 1 || !account || ix.accounts.length !== 1) {
        return blocked(p, "MALFORMED_INSTRUCTION", "SyncNative is malformed");
      }
      return { kind: "spl_sync_native", program: p, account };
    }
    case 6:
      return blocked(p, "SET_AUTHORITY", "SetAuthority can hand control of a token account or mint to another key");
    case 9:
      return blocked(p, "CLOSE_ACCOUNT", "CloseAccount sweeps the account's lamports to a chosen destination");
    default:
      return blocked(p, "TOKEN_INSTRUCTION_NOT_ALLOWED", `${name} is not allowed`);
  }
}

// ---------------------------------------------------------------- Associated Token Account

export function decodeAssociatedToken(ix: InstructionView): Action {
  const p = ASSOCIATED_TOKEN_PROGRAM;
  // Legacy "Create" has empty data; Create = 0, CreateIdempotent = 1, RecoverNested = 2.
  const tag = ix.data.length === 0 ? 0 : ix.data[0]!;
  if (ix.data.length > 1) return blocked(p, "MALFORMED_INSTRUCTION", "ATA instruction data too long");
  if (tag === 0 || tag === 1) {
    const [payer, ata, owner, mint, systemProgram, tokenProgram] = [0, 1, 2, 3, 4, 5].map((i) => key(ix, i));
    if (!payer || !ata || !owner || !mint || !systemProgram || !tokenProgram || ix.accounts.length !== 6) {
      return blocked(p, "MALFORMED_INSTRUCTION", "ATA create needs exactly 6 accounts");
    }
    if (systemProgram !== SYSTEM_PROGRAM || (tokenProgram !== TOKEN_PROGRAM && tokenProgram !== TOKEN_2022_PROGRAM)) {
      return blocked(p, "MALFORMED_INSTRUCTION", "ATA create references unexpected programs");
    }
    return { kind: "ata_create", payer, ata, owner, mint, tokenProgram, idempotent: tag === 1 };
  }
  return blocked(p, "ATA_INSTRUCTION_NOT_ALLOWED", tag === 2 ? "RecoverNested is not allowed" : `ATA instruction ${tag}`);
}

// ---------------------------------------------------------------- Memo

const MAX_MEMO_BYTES = 566;

export function decodeMemo(ix: InstructionView): Action {
  if (ix.data.length > MAX_MEMO_BYTES) return blocked(ix.programId, "INVALID_MEMO", "memo is too long");
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(ix.data);
    return { kind: "memo", text };
  } catch {
    return blocked(ix.programId, "INVALID_MEMO", "memo is not valid UTF-8");
  }
}

// ---------------------------------------------------------------- Compute Budget

export function decodeComputeBudget(ix: InstructionView): Action {
  const p = COMPUTE_BUDGET_PROGRAM;
  const tag = ix.data[0];
  if (ix.accounts.length !== 0) return blocked(p, "MALFORMED_INSTRUCTION", "compute budget takes no accounts");
  switch (tag) {
    case 1:
      if (ix.data.length !== 5) return blocked(p, "MALFORMED_INSTRUCTION", "RequestHeapFrame must be 5 bytes");
      return { kind: "heap_frame", bytes: u32(ix.data, 1) };
    case 2:
      if (ix.data.length !== 5) return blocked(p, "MALFORMED_INSTRUCTION", "SetComputeUnitLimit must be 5 bytes");
      return { kind: "compute_unit_limit", units: u32(ix.data, 1) };
    case 3:
      if (ix.data.length !== 9) return blocked(p, "MALFORMED_INSTRUCTION", "SetComputeUnitPrice must be 9 bytes");
      return { kind: "compute_unit_price", microLamports: u64(ix.data, 1) };
    default:
      return blocked(p, "COMPUTE_BUDGET_NOT_ALLOWED", `compute budget instruction ${String(tag)} is not allowed`);
  }
}

// ---------------------------------------------------------------- dispatch

export function decodeInstruction(ix: InstructionView): Action | undefined {
  switch (ix.programId) {
    case SYSTEM_PROGRAM:
      return decodeSystem(ix);
    case TOKEN_PROGRAM:
    case TOKEN_2022_PROGRAM:
      return decodeToken(ix);
    case ASSOCIATED_TOKEN_PROGRAM:
      return decodeAssociatedToken(ix);
    case MEMO_PROGRAM:
    case MEMO_PROGRAM_V1:
      return decodeMemo(ix);
    case COMPUTE_BUDGET_PROGRAM:
      return decodeComputeBudget(ix);
    default:
      return undefined;
  }
}
