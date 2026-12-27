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
import { parseStrictJsonObject } from "../grok-adapter.js";

export const MCP_PROTOCOL_VERSION = "2025-06-18";

const MAX_MCP_LINE_BYTES = 128 * 1024;
const MAX_SESSION_ID_LEN = 256;
const MAX_REASON_LEN = 512;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v) as unknown;
  return proto === Object.prototype || proto === null;
}

function isValidRpcId(id: unknown): id is string | number | null {
  return id === null || typeof id === "string" || (typeof id === "number" && Number.isFinite(id));
}

function hasOwn(obj: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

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

const TOOL_ALLOWED_ARGS: ReadonlyMap<string, ReadonlySet<string>> = new Map(
  TOOLS.map((t) => [t.name, new Set(Object.keys((t.inputSchema.properties as Record<string, unknown>) ?? {}))]),
);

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
    if (!isPlainObject(msg)) {
      return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "invalid request" } };
    }
    const req = msg as unknown as RpcRequest;
    const hasId = hasOwn(msg, "id") && req.id !== undefined;
    if (req.jsonrpc !== "2.0" || typeof req.method !== "string" || req.method.length === 0) {
      return { jsonrpc: "2.0", id: hasId && isValidRpcId(req.id) ? req.id : null, error: { code: -32600, message: "invalid request" } };
    }
    if (hasId && !isValidRpcId(req.id)) {
      return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "invalid request id" } };
    }
    if (!hasId) return undefined; // notifications/initialized and friends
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
        if (!isPlainObject(req.params)) return fail(-32602, "params must be an object");
        const name = req.params.name;
        const rawArgs = hasOwn(req.params, "arguments") ? req.params.arguments : {};
        if (typeof name !== "string" || !TOOL_ALLOWED_ARGS.has(name)) {
          return fail(-32602, `unknown tool ${String(name)}`);
        }
        if (!isPlainObject(rawArgs)) return fail(-32602, "tool arguments must be an object");
        const allowedKeys = TOOL_ALLOWED_ARGS.get(name)!;
        for (const k of Object.keys(rawArgs)) {
          if (FORBIDDEN_KEYS.has(k) || !allowedKeys.has(k)) {
            return fail(-32602, `unexpected argument "${k}" for tool ${name}`);
          }
        }
        try {
          const out = await this.callTool(name, rawArgs);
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
    if (!isPlainObject(args)) throw new Error("arguments must be a plain object");
    const allowedKeys = TOOL_ALLOWED_ARGS.get(name);
    if (!allowedKeys) throw new Error(`unknown tool ${name}`);
    for (const k of Object.keys(args)) {
      if (FORBIDDEN_KEYS.has(k) || !allowedKeys.has(k)) {
        throw new Error(`unexpected argument "${k}" for tool ${name}`);
      }
    }
    const str = (k: string, maxLen?: number): string => {
      const v = hasOwn(args, k) ? args[k] : undefined;
      if (typeof v !== "string" || v.length === 0) throw new Error(`argument ${k} must be a non-empty string`);
      if (maxLen !== undefined && v.length > maxLen) throw new Error(`argument ${k} exceeds ${maxLen} characters`);
      if (k !== "tx" && CONTROL_CHAR_RE.test(v)) throw new Error(`argument ${k} contains forbidden control characters`);
      return v;
    };
    switch (name) {
      case "openguard_quote_policy":
        return { policy: describePolicy(this.fw.policy), remaining: this.fw.remaining() };
      case "openguard_verify_intent": {
        const p = this.fw.policy;
        const rawIntent = hasOwn(args, "intent") ? args.intent : undefined;
        const signer = isPlainObject(rawIntent) && hasOwn(rawIntent, "signer") ? rawIntent.signer : undefined;
        try {
          const intent = verifySignedIntent(rawIntent, {
            trustedSigners: p.intentSigners,
            cluster: p.cluster,
            agent: p.agentWallet,
            sessionId: str("sessionId", MAX_SESSION_ID_LEN),
            now: this.fw.now(),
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
          sessionId: str("sessionId", MAX_SESSION_ID_LEN),
          dryRun: name === "openguard_simulate_tx",
        };
        if (hasOwn(args, "intent") && args.intent !== undefined) req.intent = args.intent;
        if (hasOwn(args, "idempotencyKey") && args.idempotencyKey !== undefined) {
          req.idempotencyKey = str("idempotencyKey", MAX_SESSION_ID_LEN);
        }
        if (hasOwn(args, "simulation") && args.simulation !== undefined) {
          req.simulation = args.simulation as NonNullable<typeof req.simulation>;
        }
        return this.fw.evaluate(req);
      }
      case "openguard_revoke_session": {
        const reason = hasOwn(args, "reason") && args.reason !== undefined
          ? str("reason", MAX_REASON_LEN)
          : "revoked via MCP";
        const entry = this.fw.revokeSession(str("sessionId", MAX_SESSION_ID_LEN), reason);
        return { revoked: true, audit: { seq: entry.seq, hash: entry.hash } };
      }
      case "openguard_audit_receipt": {
        const entries = this.fw.audit.all();
        if (hasOwn(args, "seq") && args.seq !== undefined) {
          if (!Number.isSafeInteger(args.seq) || (args.seq as number) < 0) {
            throw new Error("seq must be a non-negative integer");
          }
          const entry = entries[args.seq as number];
          return { entry: entry ?? null, chain: verifyChain(entries) };
        }
        const entry = entries.length > 0 ? entries[entries.length - 1] : null;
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
        const parsed = parseStrictJsonObject(line, MAX_MCP_LINE_BYTES);
        if (!parsed.ok) {
          const code = parsed.code === "ARGUMENTS_TOO_LARGE" ? -32600 : -32700;
          output.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code, message: parsed.detail } }) + "\n");
          return;
        }
        const res = await this.handle(parsed.value);
        if (res) output.write(JSON.stringify(res, (_k, v: unknown) => (typeof v === "bigint" ? v.toString() : v)) + "\n");
      });
    });
    return new Promise((resolve) => rl.on("close", () => void chain.then(resolve)));
  }
}
