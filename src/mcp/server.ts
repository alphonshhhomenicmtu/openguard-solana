// Minimal Model Context Protocol server over stdio (newline-delimited JSON-RPC 2.0).
//
// It exposes the six tools named in the OpenGuard-Solana proposal. None of
// them signs anything, and none of them can approve a held transaction:
// approving holds is a human action available only through the CLI.

import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { verifySignedIntent, intentHash, IntentError } from "../intent.js";
import { describePolicy } from "../policy.js";
import { verifyChain } from "../audit.js";
import type { Firewall } from "../firewall.js";

export const MCP_PROTOCOL_VERSION = "2025-06-18";

interface ToolDef {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

const txProps = {
  tx: { type: "string", description: "Base64 serialized Solana transaction (legacy or v0)" },
  sessionId: { type: "string" },
  intent: { type: "object", description: "Signed OPENGUARD_SOL_INTENT_v1 envelope" },
  idempotencyKey: { type: "string" },
  simulation: { type: "object", description: "SimulationEvidence from simulateTransaction" },
};

export const TOOLS: readonly ToolDef[] = [
  {
    name: "openguard_quote_policy",
    description: "Show the active policy: allowed programs, spend caps, and remaining rolling headroom.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "openguard_verify_intent",
    description: "Check a signed OPENGUARD_SOL_INTENT_v1 envelope without consuming its nonce.",
    inputSchema: {
      type: "object",
      properties: { intent: { type: "object" }, sessionId: { type: "string" } },
      required: ["intent", "sessionId"],
      additionalProperties: false,
    },
  },
  {
    name: "openguard_simulate_tx",
    description: "Dry-run the firewall on a transaction. Returns the verdict without recording spend.",
    inputSchema: { type: "object", properties: txProps, required: ["tx", "sessionId"], additionalProperties: false },
  },
  {
    name: "openguard_execute_spl",
    description:
      "Evaluate a transaction for real: on AutoApprove the spend is recorded and the tx hash is marked used. " +
      "This tool never signs. A separate signer must only sign transactions whose hash this tool approved.",
    inputSchema: { type: "object", properties: txProps, required: ["tx", "sessionId"], additionalProperties: false },
  },
  {
    name: "openguard_revoke_session",
    description: "Revoke an agent session. All later transactions and pending holds for it are rejected.",
    inputSchema: {
      type: "object",
      properties: { sessionId: { type: "string" }, reason: { type: "string" } },
      required: ["sessionId"],
      additionalProperties: false,
    },
  },
  {
    name: "openguard_audit_receipt",
    description: "Return one audit entry (or the latest) plus a verification of the whole hash chain.",
    inputSchema: {
      type: "object",
      properties: { seq: { type: "integer", minimum: 0 } },
      additionalProperties: false,
    },
  },
];

interface RpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

type Json = Record<string, unknown>;

export class OpenGuardMcpServer {
  constructor(private readonly fw: Firewall) {}

  /** Handle one JSON-RPC message. Returns undefined for notifications. */
  async handle(msg: unknown): Promise<Json | undefined> {
    const req = msg as RpcRequest;
    const isRequest = req !== null && typeof req === "object" && "id" in req && req.id !== undefined;
    if (!req || typeof req !== "object" || req.jsonrpc !== "2.0" || typeof req.method !== "string") {
      return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "invalid request" } };
    }
    if (!isRequest) return undefined; // notifications/initialized and friends
    const reply = (result: unknown): Json => ({ jsonrpc: "2.0", id: req.id ?? null, result });
    const fail = (code: number, message: string): Json => ({ jsonrpc: "2.0", id: req.id ?? null, error: { code, message } });

    switch (req.method) {
      case "initialize":
        return reply({
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: "openguard-solana", version: "0.1.0-preview.1" },
        });
      case "ping":
        return reply({});
      case "tools/list":
        return reply({ tools: TOOLS });
      case "tools/call": {
        const name = req.params?.name;
        const args = (req.params?.arguments ?? {}) as Json;
        if (typeof name !== "string" || !TOOLS.some((t) => t.name === name)) return fail(-32602, `unknown tool ${String(name)}`);
        try {
          const out = await this.callTool(name, args);
          return reply({ content: [{ type: "text", text: JSON.stringify(out, null, 2) }], isError: false });
        } catch (err) {
          const message = err instanceof Error ? err.message : String(err);
          return reply({ content: [{ type: "text", text: message }], isError: true });
        }
      }
      default:
        return fail(-32601, `method not found: ${req.method}`);
    }
  }

  async callTool(name: string, args: Json): Promise<unknown> {
    const str = (k: string): string => {
      const v = args[k];
      if (typeof v !== "string" || v.length === 0) throw new Error(`argument ${k} must be a non-empty string`);
      return v;
    };
    switch (name) {
      case "openguard_quote_policy":
        return { policy: describePolicy(this.fw.policy), remaining: this.fw.remaining() };
      case "openguard_verify_intent": {
        const p = this.fw.policy;
        const signer = (args.intent as { signer?: unknown } | undefined)?.signer;
        try {
          const intent = verifySignedIntent(args.intent, {
            trustedSigners: p.intentSigners,
            cluster: p.cluster,
            agent: p.agentWallet,
            sessionId: str("sessionId"),
            now: Date.now(),
            maxTtlMs: p.maxIntentTtlMs,
            lastNonce: typeof signer === "string" ? this.fw.state.lastNonce(signer) : undefined,
          });
          return { valid: true, intentHash: intentHash(intent), intent };
        } catch (err) {
          if (err instanceof IntentError) return { valid: false, code: err.code, detail: err.message };
          throw err;
        }
      }
      case "openguard_simulate_tx":
      case "openguard_execute_spl": {
        const req: Parameters<Firewall["evaluate"]>[0] = {
          tx: str("tx"),
          sessionId: str("sessionId"),
          dryRun: name === "openguard_simulate_tx",
        };
        if (args.intent !== undefined) req.intent = args.intent;
        if (typeof args.idempotencyKey === "string") req.idempotencyKey = args.idempotencyKey;
        if (args.simulation !== undefined) req.simulation = args.simulation as NonNullable<typeof req.simulation>;
        return this.fw.evaluate(req);
      }
      case "openguard_revoke_session": {
        const reason = typeof args.reason === "string" ? args.reason : "revoked via MCP";
        const entry = this.fw.revokeSession(str("sessionId"), reason);
        return { revoked: true, audit: { seq: entry.seq, hash: entry.hash } };
      }
      case "openguard_audit_receipt": {
        const entries = this.fw.audit.all();
        const seq = args.seq === undefined ? entries.length - 1 : args.seq;
        if (!Number.isSafeInteger(seq)) throw new Error("seq must be an integer");
        const entry = entries[seq as number];
        return { entry: entry ?? null, chain: verifyChain(entries) };
      }
      default:
        throw new Error(`unknown tool ${name}`);
    }
  }

  /** Serve on stdio until the input closes. Logs go to stderr so stdout stays pure JSON-RPC. */
  serve(input: Readable = process.stdin, output: Writable = process.stdout): Promise<void> {
    const rl = createInterface({ input, crlfDelay: Infinity });
    let chain = Promise.resolve();
    rl.on("line", (line) => {
      if (line.trim() === "") return;
      // Serialize handling so state changes happen in arrival order.
      chain = chain.then(async () => {
        let msg: unknown;
        try {
          msg = JSON.parse(line);
        } catch {
          output.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }) + "\n");
          return;
        }
        const res = await this.handle(msg);
        if (res) output.write(JSON.stringify(res, (_k, v: unknown) => (typeof v === "bigint" ? v.toString() : v)) + "\n");
      });
    });
    return new Promise((resolve) => rl.on("close", () => void chain.then(resolve)));
  }
}
