#!/usr/bin/env node
// openguard-solana CLI.
//
//   openguard-solana decode  --tx <base64|@file>
//   openguard-solana check   --policy policy.json --tx <base64|@file> --session <id>
//                            [--intent intent.json] [--simulation sim.json] [--state dir] [--dry-run]
//   openguard-solana hold    list|approve|reject [id] --policy policy.json --state dir [--approver name]
//   openguard-solana audit   verify --state dir
//   openguard-solana mcp     --policy policy.json [--state dir]
//
// The CLI never asks for, reads, or stores a private key.

import { readFileSync, realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { AuditLog, verifyChain, type AuditEntry } from "../audit.js";
import { resolveAccounts } from "../alt.js";
import { decodeInstruction } from "../decoders/index.js";
import { Firewall } from "../firewall.js";
import { OpenGuardMcpServer } from "../mcp/server.js";
import { parsePolicy } from "../policy.js";
import { RpcLookupResolver, SolanaRpc, rpcMintResolver } from "../simulation.js";
import { FileStore, FirewallState, MemoryStore } from "../state.js";
import { parseTransactionInput } from "../wire.js";

const USAGE = `usage: openguard-solana <decode|check|hold|audit|mcp> [options]
  decode  --tx <base64|@file>
  check   --policy <file> --tx <base64|@file> --session <id> [--intent <file>] [--simulation <file>] [--state <dir>] [--rpc <url>] [--dry-run]
  hold    list|approve|reject [id] --policy <file> --state <dir> [--approver <name>]
  audit   verify --state <dir>
  mcp     --policy <file> [--state <dir>] [--rpc <url>]`;

function json(value: unknown): string {
  return JSON.stringify(value, (_k, v: unknown) => (typeof v === "bigint" ? v.toString() : v), 2);
}

function readValue(arg: string): string {
  return arg.startsWith("@") ? readFileSync(arg.slice(1), "utf8").trim() : arg;
}

function readJson(path: string): unknown {
  return JSON.parse(readFileSync(path, "utf8")) as unknown;
}

function build(values: Record<string, string | boolean | undefined>): Firewall {
  if (typeof values.policy !== "string") throw new Error("--policy is required");
  const policy = parsePolicy(readJson(values.policy));
  const dir = typeof values.state === "string" ? values.state : undefined;
  const state = new FirewallState(dir ? new FileStore(join(dir, "state.json")) : new MemoryStore());
  const audit = new AuditLog(dir ? join(dir, "audit.jsonl") : undefined);
  const opts: ConstructorParameters<typeof Firewall>[0] = { policy, state, audit };
  if (typeof values.rpc === "string") {
    const rpc = new SolanaRpc(values.rpc);
    opts.lookupResolver = new RpcLookupResolver(rpc);
    opts.mintResolver = rpcMintResolver(rpc);
  }
  return new Firewall(opts);
}

export async function main(argv: string[]): Promise<number> {
  const { values, positionals, tokens } = parseArgs({
    args: argv,
    allowPositionals: true,
    tokens: true,
    options: {
      policy: { type: "string" },
      tx: { type: "string" },
      session: { type: "string" },
      intent: { type: "string" },
      simulation: { type: "string" },
      state: { type: "string" },
      rpc: { type: "string" },
      approver: { type: "string" },
      "dry-run": { type: "boolean" },
      help: { type: "boolean", short: "h" },
    },
  });
  const seenOpts = new Set<string>();
  for (const t of tokens) {
    if (t.kind !== "option") continue;
    if (seenOpts.has(t.name)) throw new Error(`duplicate option --${t.name}`);
    seenOpts.add(t.name);
  }
  const [cmd, sub, id, extra] = positionals;
  if (values.help || !cmd) {
    console.log(USAGE);
    return values.help ? 0 : 2;
  }

  switch (cmd) {
    case "decode": {
      if (sub !== undefined) throw new Error(`unexpected argument "${sub}"`);
      if (!values.tx) throw new Error("--tx is required");
      const tx = parseTransactionInput(readValue(values.tx));
      const accounts = await resolveAccounts(tx.message, undefined).catch(() => undefined);
      const instructions = tx.message.instructions.map((ix) => {
        const programId = tx.message.staticAccountKeys[ix.programIdIndex]!;
        const decoded = accounts
          ? decodeInstruction({ programId, accounts: ix.accountIndexes.map((k) => accounts[k]!), data: ix.data })
          : undefined;
        return { programId, decoded: decoded ?? { kind: "unresolved-or-unknown" } };
      });
      console.log(json({ version: tx.message.version, header: tx.message.header, accounts: tx.message.staticAccountKeys, lookups: tx.message.addressTableLookups, instructions }));
      return 0;
    }
    case "check": {
      if (sub !== undefined) throw new Error(`unexpected argument "${sub}"`);
      if (!values.tx || !values.session) throw new Error("--tx and --session are required");
      const fw = build(values);
      const req: Parameters<Firewall["evaluate"]>[0] = {
        tx: readValue(values.tx),
        sessionId: values.session,
        dryRun: values["dry-run"] === true,
      };
      if (values.intent) req.intent = readJson(values.intent);
      if (values.simulation) req.simulation = readJson(values.simulation) as NonNullable<typeof req.simulation>;
      const decision = await fw.evaluate(req);
      console.log(json(decision));
      return decision.verdict === "AutoApprove" ? 0 : decision.verdict === "HoldForHuman" ? 3 : 1;
    }
    case "hold": {
      if (!values.state) throw new Error("--state is required for hold commands");
      const fw = build(values);
      const approver = values.approver ?? process.env.USER ?? "operator";
      if (sub === "list") {
        if (id !== undefined) throw new Error(`unexpected argument "${id}"`);
        console.log(json(fw.state.listHolds(Date.now()).map(({ txBase64: _tx, ...rest }) => rest)));
        return 0;
      }
      if ((sub === "approve" || sub === "reject") && id && extra === undefined) {
        const d = sub === "approve" ? fw.approveHold(id, approver) : fw.rejectHold(id, approver);
        console.log(json(d));
        return d.verdict === "AutoApprove" || d.reasons[0]?.code === "HUMAN_REJECTED" ? 0 : 1;
      }
      throw new Error("usage: hold list | hold approve <id> | hold reject <id>");
    }
    case "audit": {
      if (sub !== "verify" || !values.state || id !== undefined) throw new Error("usage: audit verify --state <dir>");
      const lines = readFileSync(join(values.state, "audit.jsonl"), "utf8").split("\n").filter(l => l.trim());
      const entries: AuditEntry[] = [];
      for (const [i, l] of lines.entries()) {
        try {
          entries.push(JSON.parse(l) as AuditEntry);
        } catch {
          const result = { ok: false, brokenAt: i, reason: "corrupt JSON line in audit log" };
          console.log(json(result));
          return 1;
        }
      }
      const result = verifyChain(entries);
      console.log(json(result));
      return result.ok ? 0 : 1;
    }
    case "mcp": {
      if (sub !== undefined) throw new Error(`unexpected argument "${sub}"`);
      const fw = build(values);
      console.error("openguard-solana MCP server ready on stdio");
      await new OpenGuardMcpServer(fw).serve();
      return 0;
    }
    default:
      console.error(USAGE);
      return 2;
  }
}

const isEntry = import.meta.main ?? (process.argv[1] !== undefined && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href);
if (isEntry) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (err: unknown) => {
      console.error(`openguard-solana: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(2);
    },
  );
}
