// xAI Grok API client and fail-closed tool-call policy firewall.
//
// Two layers, zero external dependencies:
//   1. GrokClient: hardened OpenAI-compatible client for api.x.ai with strict
//      HTTPS enforcement, timeout + jittered retries, 429 cooldown tracking,
//      and key/header redaction across all errors and logs.
//   2. guardGrokToolCalls(): synchronous, fail-closed policy interceptor that
//      inspects every tool_call before execution — strict JSON parsing
//      (rejecting duplicate keys and prototype-pollution keys), tool and
//      recipient allowlists, BigInt per-call and rolling-window spend caps,
//      replay/idempotency tracking, secret-exfiltration blocking, and
//      hash-chained audit receipts.
//
// Neither layer ever reads, stores, or touches a Solana private key.

import { createHash } from "node:crypto";
import { AuditLog } from "./audit.js";
import { isPubkey } from "./base58.js";
import { canonicalize } from "./jcs.js";
import { TOOLS } from "./mcp/server.js";
import type { Policy } from "./policy.js";
import { U64_MAX } from "./programs.js";

export const XAI_DEFAULT_BASE_URL = "https://api.x.ai/v1";
export const XAI_CHAT_COMPLETIONS_PATH = "/chat/completions";
export const GROK_RECEIPT_VERSION = "OPENGUARD_GROK_RECEIPT_v1";
export const REDACTED = "[REDACTED]";

export const GROK_MODELS = [
  "grok-3",
  "grok-3-mini",
  "grok-4",
  "grok-4-fast",
  "grok-code",
  "grok-code-fast-1",
] as const;

export type GrokModelId = (typeof GROK_MODELS)[number] | (string & {});

const DAY_MS = 24 * 3_600_000;
const HOUR_MS = 3_600_000;
const DECIMAL_UINT = /^(0|[1-9][0-9]*)$/;
const MODEL_ID_RE = /^[A-Za-z0-9._:/-]{1,128}$/;
const FORBIDDEN_JSON_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const SENSITIVE_HEADER_RE = /^(authorization|proxy-authorization|x-api-key|api-key|cookie|set-cookie)$/i;

const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_RETRIES = 2;
const DEFAULT_BASE_RETRY_DELAY_MS = 250;
const DEFAULT_MAX_RETRY_DELAY_MS = 5_000;
const DEFAULT_COOLDOWN_429_MS = 1_000;
const DEFAULT_MAX_COOLDOWN_MS = 60_000;
const DEFAULT_MAX_TOOL_CALLS = 16;
const DEFAULT_MAX_ARGS_BYTES = 65_536;
const DEFAULT_MAX_JSON_DEPTH = 32;

// ---------------------------------------------------------------- redaction

const SECRET_PATTERNS: readonly [RegExp, string][] = [
  [/(\bauthorization\s*[:=]\s*["']?bearer\s+)[^\s"',;}\]]+/gi, `$1${REDACTED}`],
  [/("authorization"\s*:\s*")[^"]+(")/gi, `$1${REDACTED}$2`],
  [/(\bbearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, `$1${REDACTED}`],
  [/(\b(?:x-api-key|api-key|api_key|xai_api_key)\s*[:=]\s*["']?)[^\s"',;}\]]+/gi, `$1${REDACTED}`],
  [/\bxai-[A-Za-z0-9_-]{8,}\b/g, REDACTED],
  [/\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{12,}\b/g, REDACTED],
];

const EXFIL_DETECT_PATTERNS: readonly RegExp[] = [
  /\bauthorization\s*:\s*bearer\s+\S+/i,
  /\bbearer\s+[A-Za-z0-9._~+/=-]{12,}/i,
  /\bxai-[A-Za-z0-9_-]{12,}\b/,
  /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b/,
];

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Scrub API keys, Bearer tokens, and caller-supplied secrets from arbitrary text. */
export function redactSecrets(text: string, extraSecrets: readonly string[] = []): string {
  let out = text;
  const uniqueSecrets = [...new Set(extraSecrets.filter((s) => s.length >= 4))].sort((a, b) => b.length - a.length);
  for (const secret of uniqueSecrets) {
    out = out.replace(new RegExp(escapeRegex(secret), "g"), REDACTED);
  }
  for (const [pattern, replacement] of SECRET_PATTERNS) {
    out = out.replace(pattern, replacement);
  }
  return out;
}

/** Return a copy of headers with credential headers and embedded secrets scrubbed. */
export function redactHeaders(
  headers: Readonly<Record<string, string>>,
  extraSecrets: readonly string[] = [],
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    out[k] = SENSITIVE_HEADER_RE.test(k) ? REDACTED : redactSecrets(v, extraSecrets);
  }
  return out;
}

function containsSecret(text: string, knownSecrets: readonly string[]): boolean {
  for (const secret of knownSecrets) {
    if (secret.length >= 4 && text.includes(secret)) return true;
  }
  return EXFIL_DETECT_PATTERNS.some((re) => re.test(text));
}

// ---------------------------------------------------------------- xAI types

export interface GrokToolDefinition {
  type: "function";
  function: {
    name: string;
    description: string;
    parameters: Record<string, unknown>;
  };
}

export interface GrokToolCall {
  id: string;
  type: "function";
  function: {
    name: string;
    arguments: string;
  };
}

export interface GrokChatMessage {
  role: "system" | "user" | "assistant" | "tool" | (string & {});
  content?: string | null;
  name?: string;
  tool_call_id?: string;
  tool_calls?: GrokToolCall[];
}

export interface GrokChatCompletionRequest {
  model?: GrokModelId;
  messages: readonly GrokChatMessage[];
  tools?: readonly GrokToolDefinition[];
  tool_choice?: "none" | "auto" | "required" | { type: "function"; function: { name: string } };
  temperature?: number;
  max_tokens?: number;
  user?: string;
  signal?: AbortSignal;
}

export interface GrokChatChoice {
  index?: number;
  message?: GrokChatMessage;
  finish_reason?: string | null;
}

export interface GrokChatCompletion {
  id?: string;
  object?: string;
  created?: number;
  model?: string;
  choices: GrokChatChoice[];
  usage?: {
    prompt_tokens?: number;
    completion_tokens?: number;
    total_tokens?: number;
  };
}

/** Convert OpenGuard MCP tool definitions into OpenAI/xAI function-calling schema. */
export function mcpToolsToGrokTools(
  tools: readonly { name: string; description: string; inputSchema: Record<string, unknown> }[] = TOOLS,
): GrokToolDefinition[] {
  return tools.map((t) => ({
    type: "function",
    function: {
      name: t.name,
      description: t.description,
      parameters: t.inputSchema,
    },
  }));
}

// ---------------------------------------------------------------- xAI HTTP client

export type GrokClientErrorCode =
  | "MISSING_API_KEY"
  | "INVALID_BASE_URL"
  | "INSECURE_BASE_URL"
  | "INVALID_MODEL"
  | "INVALID_REQUEST"
  | "TIMEOUT"
  | "ABORTED"
  | "NETWORK_ERROR"
  | "RATE_LIMITED"
  | "HTTP_ERROR"
  | "INVALID_RESPONSE";

export class GrokClientError extends Error {
  readonly code: GrokClientErrorCode;
  readonly status: number | undefined;
  readonly retryAfterMs: number | undefined;
  readonly attempts: number;

  constructor(
    code: GrokClientErrorCode,
    message: string,
    meta: { status?: number; retryAfterMs?: number; attempts?: number } = {},
  ) {
    super(message);
    this.name = "GrokClientError";
    this.code = code;
    this.status = meta.status;
    this.retryAfterMs = meta.retryAfterMs;
    this.attempts = meta.attempts ?? 0;
  }
}

export interface GrokFetchResponse {
  ok: boolean;
  status: number;
  headers?: { get(name: string): string | null } | Readonly<Record<string, string | undefined>>;
  text(): Promise<string>;
}

export type GrokFetchLike = (
  url: string,
  init: {
    method: "POST";
    headers: Record<string, string>;
    body: string;
    signal?: AbortSignal;
  },
) => Promise<GrokFetchResponse>;

export interface GrokClientOptions {
  /** Defaults to env.XAI_API_KEY (process.env.XAI_API_KEY). Never logged or serialized. */
  apiKey?: string;
  /** Optional environment map override for reading XAI_API_KEY in tests. */
  env?: Readonly<Record<string, string | undefined>>;
  /** API base URL. Must use https:// with no embedded credentials. Defaults to https://api.x.ai/v1. */
  baseUrl?: string;
  /** Default Grok model ID (e.g. "grok-3", "grok-4", "grok-code"). Defaults to "grok-3". */
  model?: GrokModelId;
  /** Per-attempt HTTP timeout in ms. Defaults to 30000. */
  timeoutMs?: number;
  /** Maximum retries on 429, 5xx, network errors, and timeouts. Defaults to 2. */
  maxRetries?: number;
  /** Base exponential backoff delay in ms. Defaults to 250. */
  baseRetryDelayMs?: number;
  /** Maximum exponential backoff delay in ms. Defaults to 5000. */
  maxRetryDelayMs?: number;
  /** Minimum cooldown applied on HTTP 429 when Retry-After is absent. Defaults to 1000. */
  cooldown429Ms?: number;
  /** Maximum Retry-After cooldown honored in ms. Defaults to 60000. */
  maxCooldownMs?: number;
  /** When true, sleep out an active 429 cooldown instead of failing fast. Defaults to false. */
  waitForCooldown?: boolean;
  /** Injectable fetch transport for offline tests. Defaults to globalThis.fetch. */
  fetch?: GrokFetchLike;
  /** Injectable clock for deterministic tests. Defaults to Date.now. */
  clock?: () => number;
  /** Injectable sleep for deterministic tests. */
  sleep?: (ms: number) => Promise<void>;
  /** Injectable RNG in [0, 1) for deterministic jitter tests. Defaults to Math.random. */
  random?: () => number;
}

/** Validate an xAI base URL and resolve the chat completions HTTPS endpoint. */
export function resolveXaiEndpoint(rawBaseUrl: string): string {
  if (typeof rawBaseUrl !== "string" || rawBaseUrl.trim().length === 0) {
    throw new GrokClientError("INVALID_BASE_URL", "xAI baseUrl must be a non-empty HTTPS URL");
  }
  let parsed: URL;
  try {
    parsed = new URL(rawBaseUrl);
  } catch {
    throw new GrokClientError("INVALID_BASE_URL", `invalid xAI baseUrl: ${redactSecrets(rawBaseUrl)}`);
  }
  if (parsed.protocol !== "https:") {
    throw new GrokClientError(
      "INSECURE_BASE_URL",
      `xAI baseUrl must use https: (got ${parsed.protocol})`,
    );
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new GrokClientError("INSECURE_BASE_URL", "xAI baseUrl must not embed credentials");
  }
  if (parsed.hostname.length === 0) {
    throw new GrokClientError("INVALID_BASE_URL", "xAI baseUrl must include a hostname");
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    throw new GrokClientError("INVALID_BASE_URL", "xAI baseUrl must not contain query parameters or fragments");
  }
  const trimmedPath = parsed.pathname.replace(/\/+$/, "");
  const fullPath = trimmedPath.endsWith(XAI_CHAT_COMPLETIONS_PATH)
    ? trimmedPath
    : `${trimmedPath}${XAI_CHAT_COMPLETIONS_PATH}`;
  return `${parsed.origin}${fullPath}`;
}

function assertValidModel(model: string): string {
  if (typeof model !== "string" || !MODEL_ID_RE.test(model)) {
    throw new GrokClientError("INVALID_MODEL", `invalid Grok model ID: ${JSON.stringify(model)}`);
  }
  return model;
}

function positiveInt(value: number | undefined, fallback: number, what: string, allowZero = false): number {
  if (value === undefined) return fallback;
  const min = allowZero ? 0 : 1;
  if (!Number.isSafeInteger(value) || value < min) {
    throw new GrokClientError("INVALID_REQUEST", `${what} must be an integer >= ${min}`);
  }
  return value;
}

function readHeader(headers: GrokFetchResponse["headers"], name: string): string | undefined {
  if (!headers) return undefined;
  if (typeof (headers as { get?: unknown }).get === "function") {
    return (headers as { get(k: string): string | null }).get(name) ?? undefined;
  }
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers as Readonly<Record<string, string | undefined>>)) {
    if (k.toLowerCase() === target) return v;
  }
  return undefined;
}

function parseRetryAfterMs(raw: string | undefined, now: number): number | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    const secs = Number(trimmed);
    if (Number.isFinite(secs) && secs >= 0) return Math.ceil(secs * 1_000);
  }
  const ts = Date.parse(trimmed);
  if (Number.isFinite(ts)) return Math.max(0, ts - now);
  return undefined;
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export class GrokClient {
  readonly #apiKey: string;
  readonly endpoint: string;
  readonly model: GrokModelId;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly baseRetryDelayMs: number;
  private readonly maxRetryDelayMs: number;
  private readonly cooldown429Ms: number;
  private readonly maxCooldownMs: number;
  private readonly waitForCooldown: boolean;
  private readonly fetchImpl: GrokFetchLike;
  private readonly clock: () => number;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly random: () => number;
  private cooldownUntil = 0;

  constructor(opts: GrokClientOptions = {}) {
    const env = opts.env ?? process.env;
    const rawKey = (opts.apiKey ?? env.XAI_API_KEY ?? "").trim();
    if (rawKey.length === 0) {
      throw new GrokClientError(
        "MISSING_API_KEY",
        "XAI_API_KEY is required (set process.env.XAI_API_KEY or pass apiKey explicitly)",
      );
    }
    this.#apiKey = rawKey;
    this.endpoint = resolveXaiEndpoint(opts.baseUrl ?? XAI_DEFAULT_BASE_URL);
    this.model = assertValidModel(opts.model ?? "grok-3");
    this.timeoutMs = positiveInt(opts.timeoutMs, DEFAULT_TIMEOUT_MS, "timeoutMs");
    this.maxRetries = positiveInt(opts.maxRetries, DEFAULT_MAX_RETRIES, "maxRetries", true);
    this.baseRetryDelayMs = positiveInt(opts.baseRetryDelayMs, DEFAULT_BASE_RETRY_DELAY_MS, "baseRetryDelayMs");
    this.maxRetryDelayMs = positiveInt(opts.maxRetryDelayMs, DEFAULT_MAX_RETRY_DELAY_MS, "maxRetryDelayMs");
    this.cooldown429Ms = positiveInt(opts.cooldown429Ms, DEFAULT_COOLDOWN_429_MS, "cooldown429Ms");
    this.maxCooldownMs = positiveInt(opts.maxCooldownMs, DEFAULT_MAX_COOLDOWN_MS, "maxCooldownMs");
    this.waitForCooldown = opts.waitForCooldown === true;
    this.fetchImpl = opts.fetch ?? (globalThis.fetch as unknown as GrokFetchLike);
    this.clock = opts.clock ?? Date.now;
    this.sleep = opts.sleep ?? defaultSleep;
    this.random = opts.random ?? Math.random;
  }

  get cooldownRemainingMs(): number {
    return Math.max(0, this.cooldownUntil - this.clock());
  }

  toJSON(): Record<string, unknown> {
    return {
      endpoint: this.endpoint,
      model: this.model,
      timeoutMs: this.timeoutMs,
      maxRetries: this.maxRetries,
      cooldownRemainingMs: this.cooldownRemainingMs,
      apiKey: REDACTED,
    };
  }

  [Symbol.for("nodejs.util.inspect.custom")](): Record<string, unknown> {
    return this.toJSON();
  }

  private redact(text: string): string {
    return redactSecrets(text, [this.#apiKey]);
  }

  private clampUnit(n: number): number {
    if (!Number.isFinite(n)) return 0;
    return Math.min(0.999999, Math.max(0, n));
  }

  private retryDelayMs(attempt: number): number {
    const exp = Math.min(this.maxRetryDelayMs, this.baseRetryDelayMs * 2 ** attempt);
    const half = Math.floor(exp / 2);
    return Math.max(1, half + Math.floor(this.clampUnit(this.random()) * Math.max(1, exp - half)));
  }

  private rateLimitDelayMs(attempt: number, retryAfterHeader: string | undefined, now: number): number {
    const parsed = parseRetryAfterMs(retryAfterHeader, now);
    if (parsed !== undefined) {
      const jitter = Math.floor(this.clampUnit(this.random()) * 100);
      return Math.min(this.maxCooldownMs, Math.max(this.cooldown429Ms, parsed) + jitter);
    }
    const base = Math.min(this.maxCooldownMs, this.cooldown429Ms * 2 ** attempt);
    const jitter = Math.floor(this.clampUnit(this.random()) * Math.min(base, 500));
    return Math.min(this.maxCooldownMs, base + jitter);
  }

  async chatCompletions(req: GrokChatCompletionRequest): Promise<GrokChatCompletion> {
    const model = assertValidModel(req.model ?? this.model);
    if (!Array.isArray(req.messages) || req.messages.length === 0) {
      throw new GrokClientError("INVALID_REQUEST", "messages must be a non-empty array");
    }

    const activeCooldown = this.cooldownUntil - this.clock();
    if (activeCooldown > 0) {
      if (this.waitForCooldown) {
        await this.sleep(activeCooldown);
      } else {
        throw new GrokClientError(
          "RATE_LIMITED",
          `xAI API client is in 429 cooldown (${activeCooldown} ms remaining)`,
          { status: 429, retryAfterMs: activeCooldown, attempts: 0 },
        );
      }
    }

    const payload: Record<string, unknown> = { model, messages: req.messages };
    if (req.tools !== undefined) payload.tools = req.tools;
    if (req.tool_choice !== undefined) payload.tool_choice = req.tool_choice;
    if (req.temperature !== undefined) payload.temperature = req.temperature;
    if (req.max_tokens !== undefined) payload.max_tokens = req.max_tokens;
    if (req.user !== undefined) payload.user = req.user;
    const body = JSON.stringify(payload);

    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      const controller = new AbortController();
      let timedOut = false;
      const timer = setTimeout(() => {
        timedOut = true;
        controller.abort();
      }, this.timeoutMs);

      const onCallerAbort = () => controller.abort();
      if (req.signal) {
        if (req.signal.aborted) {
          clearTimeout(timer);
          throw new GrokClientError("ABORTED", "xAI request aborted by caller", { attempts: attempt });
        }
        req.signal.addEventListener("abort", onCallerAbort, { once: true });
      }

      let res: GrokFetchResponse;
      try {
        res = await this.fetchImpl(this.endpoint, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${this.#apiKey}`,
          },
          body,
          signal: controller.signal,
        });
      } catch (err) {
        clearTimeout(timer);
        if (req.signal) req.signal.removeEventListener("abort", onCallerAbort);
        if (req.signal?.aborted && !timedOut) {
          throw new GrokClientError("ABORTED", "xAI request aborted by caller", { attempts: attempt + 1 });
        }
        const rawMsg = err instanceof Error ? err.message : String(err);
        const safeMsg = this.redact(rawMsg);
        if (attempt < this.maxRetries) {
          await this.sleep(this.retryDelayMs(attempt));
          continue;
        }
        throw new GrokClientError(
          timedOut ? "TIMEOUT" : "NETWORK_ERROR",
          timedOut
            ? `xAI request timed out after ${this.timeoutMs} ms`
            : `xAI network error: ${safeMsg}`,
          { attempts: attempt + 1 },
        );
      }

      let rawBody = "";
      try {
        rawBody = await res.text();
      } catch (err) {
        const rawMsg = err instanceof Error ? err.message : String(err);
        if (attempt < this.maxRetries) {
          await this.sleep(this.retryDelayMs(attempt));
          continue;
        }
        throw new GrokClientError("NETWORK_ERROR", `failed to read xAI response body: ${this.redact(rawMsg)}`, {
          status: res.status,
          attempts: attempt + 1,
        });
      } finally {
        clearTimeout(timer);
        if (req.signal) req.signal.removeEventListener("abort", onCallerAbort);
      }

      if (!res.ok) {
        const snippet = this.redact(rawBody.slice(0, 512));
        if (res.status === 429) {
          const now = this.clock();
          const waitMs = this.rateLimitDelayMs(attempt, readHeader(res.headers, "retry-after"), now);
          this.cooldownUntil = Math.max(this.cooldownUntil, now + waitMs);
          if (attempt < this.maxRetries) {
            await this.sleep(waitMs);
            continue;
          }
          throw new GrokClientError(
            "RATE_LIMITED",
            `xAI API rate limited (HTTP 429, cooldown ${waitMs} ms): ${snippet}`,
            { status: 429, retryAfterMs: waitMs, attempts: attempt + 1 },
          );
        }
        if (res.status >= 500 && res.status <= 599 && attempt < this.maxRetries) {
          await this.sleep(this.retryDelayMs(attempt));
          continue;
        }
        throw new GrokClientError(
          "HTTP_ERROR",
          `xAI API error (HTTP ${res.status}): ${snippet}`,
          { status: res.status, attempts: attempt + 1 },
        );
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(rawBody);
      } catch {
        throw new GrokClientError("INVALID_RESPONSE", "xAI API returned invalid JSON", {
          status: res.status,
          attempts: attempt + 1,
        });
      }
      if (!isPlainObject(parsed) || !Array.isArray(parsed.choices)) {
        throw new GrokClientError("INVALID_RESPONSE", "xAI API response missing choices array", {
          status: res.status,
          attempts: attempt + 1,
        });
      }
      this.cooldownUntil = 0;
      return parsed as unknown as GrokChatCompletion;
    }

    throw new GrokClientError("NETWORK_ERROR", "xAI request failed after retries", {
      attempts: this.maxRetries + 1,
    });
  }

  /** Send a chat completion request and immediately evaluate all tool calls fail-closed. */
  async guardedChatCompletions(
    req: GrokChatCompletionRequest,
    policy: GrokToolPolicy,
    guardOptions: GrokGuardOptions = {},
  ): Promise<{ response: GrokChatCompletion; guard: GrokGuardResult }> {
    const response = await this.chatCompletions(req);
    const knownSecrets = [...(guardOptions.knownSecrets ?? []), this.#apiKey];
    const guard = guardGrokToolCalls(response, policy, { ...guardOptions, knownSecrets });
    return { response, guard };
  }
}

// ---------------------------------------------------------------- strict JSON parser

type JsonParseResult =
  | { ok: true; value: Record<string, unknown> }
  | { ok: false; code: string; detail: string };

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v) as unknown;
  return proto === Object.prototype || proto === null;
}

class StrictJsonError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

/**
 * RFC 8259 JSON parser that rejects non-object roots, duplicate keys (including
 * unicode-escaped duplicates), prototype-pollution keys, non-finite numbers,
 * oversized payloads, and excessive nesting depth.
 */
export function parseStrictJsonObject(
  raw: string,
  maxBytes: number = DEFAULT_MAX_ARGS_BYTES,
  maxDepth: number = DEFAULT_MAX_JSON_DEPTH,
): JsonParseResult {
  if (typeof raw !== "string") {
    return { ok: false, code: "MALFORMED_JSON_ARGS", detail: "tool arguments must be a JSON string" };
  }
  if (Buffer.byteLength(raw, "utf8") > maxBytes) {
    return {
      ok: false,
      code: "ARGUMENTS_TOO_LARGE",
      detail: `tool arguments exceed ${maxBytes} bytes`,
    };
  }

  let pos = 0;
  const len = raw.length;

  const skipWs = () => {
    while (pos < len) {
      const c = raw.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) pos++;
      else break;
    }
  };

  const parseString = (): string => {
    if (raw.charCodeAt(pos) !== 0x22) {
      throw new StrictJsonError("MALFORMED_JSON_ARGS", `expected string at offset ${pos}`);
    }
    const start = pos++;
    while (pos < len) {
      const c = raw.charCodeAt(pos);
      if (c === 0x22) {
        pos++;
        try {
          return JSON.parse(raw.slice(start, pos)) as string;
        } catch {
          throw new StrictJsonError("MALFORMED_JSON_ARGS", `invalid string escape near offset ${start}`);
        }
      }
      if (c < 0x20) {
        throw new StrictJsonError("MALFORMED_JSON_ARGS", `unescaped control character at offset ${pos}`);
      }
      if (c === 0x5c) {
        pos++;
        if (pos >= len) throw new StrictJsonError("MALFORMED_JSON_ARGS", "unterminated escape sequence");
        const esc = raw.charCodeAt(pos);
        if (esc === 0x75) {
          // \uXXXX
          if (pos + 4 >= len) throw new StrictJsonError("MALFORMED_JSON_ARGS", "incomplete unicode escape");
          for (let j = 1; j <= 4; j++) {
            const h = raw.charCodeAt(pos + j);
            const isHex = (h >= 0x30 && h <= 0x39) || (h >= 0x41 && h <= 0x46) || (h >= 0x61 && h <= 0x66);
            if (!isHex) throw new StrictJsonError("MALFORMED_JSON_ARGS", "invalid hex digit in unicode escape");
          }
          pos += 5;
        } else if (
          esc === 0x22 ||
          esc === 0x5c ||
          esc === 0x2f ||
          esc === 0x62 ||
          esc === 0x66 ||
          esc === 0x6e ||
          esc === 0x72 ||
          esc === 0x74
        ) {
          pos++;
        } else {
          throw new StrictJsonError("MALFORMED_JSON_ARGS", `invalid escape character at offset ${pos}`);
        }
      } else {
        pos++;
      }
    }
    throw new StrictJsonError("MALFORMED_JSON_ARGS", "unterminated JSON string");
  };

  const parseNumber = (): number => {
    const start = pos;
    if (raw.charCodeAt(pos) === 0x2d) pos++;
    if (pos >= len) throw new StrictJsonError("MALFORMED_JSON_ARGS", "incomplete number");
    if (raw.charCodeAt(pos) === 0x30) {
      pos++;
    } else if (raw.charCodeAt(pos) >= 0x31 && raw.charCodeAt(pos) <= 0x39) {
      while (pos < len && raw.charCodeAt(pos) >= 0x30 && raw.charCodeAt(pos) <= 0x39) pos++;
    } else {
      throw new StrictJsonError("MALFORMED_JSON_ARGS", `invalid number at offset ${start}`);
    }
    if (pos < len && raw.charCodeAt(pos) === 0x2e) {
      pos++;
      if (pos >= len || raw.charCodeAt(pos) < 0x30 || raw.charCodeAt(pos) > 0x39) {
        throw new StrictJsonError("MALFORMED_JSON_ARGS", `invalid fraction at offset ${start}`);
      }
      while (pos < len && raw.charCodeAt(pos) >= 0x30 && raw.charCodeAt(pos) <= 0x39) pos++;
    }
    if (pos < len && (raw.charCodeAt(pos) === 0x65 || raw.charCodeAt(pos) === 0x45)) {
      pos++;
      if (pos < len && (raw.charCodeAt(pos) === 0x2b || raw.charCodeAt(pos) === 0x2d)) pos++;
      if (pos >= len || raw.charCodeAt(pos) < 0x30 || raw.charCodeAt(pos) > 0x39) {
        throw new StrictJsonError("MALFORMED_JSON_ARGS", `invalid exponent at offset ${start}`);
      }
      while (pos < len && raw.charCodeAt(pos) >= 0x30 && raw.charCodeAt(pos) <= 0x39) pos++;
    }
    const num = Number(raw.slice(start, pos));
    if (!Number.isFinite(num)) {
      throw new StrictJsonError("MALFORMED_JSON_ARGS", `non-finite JSON number at offset ${start}`);
    }
    return num;
  };

  const parseValue = (depth: number): unknown => {
    if (depth > maxDepth) {
      throw new StrictJsonError("ARGUMENTS_TOO_DEEP", `JSON nesting depth exceeds ${maxDepth}`);
    }
    skipWs();
    if (pos >= len) throw new StrictJsonError("MALFORMED_JSON_ARGS", "unexpected end of JSON");
    const c = raw.charCodeAt(pos);
    if (c === 0x7b) return parseObject(depth + 1);
    if (c === 0x5b) return parseArray(depth + 1);
    if (c === 0x22) return parseString();
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) return parseNumber();
    if (raw.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (raw.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (raw.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    throw new StrictJsonError("MALFORMED_JSON_ARGS", `unexpected token at offset ${pos}`);
  };

  const parseArray = (depth: number): unknown[] => {
    pos++; // '['
    skipWs();
    const arr: unknown[] = [];
    if (pos < len && raw.charCodeAt(pos) === 0x5d) {
      pos++;
      return arr;
    }
    while (true) {
      arr.push(parseValue(depth));
      skipWs();
      if (pos >= len) throw new StrictJsonError("MALFORMED_JSON_ARGS", "unterminated JSON array");
      const next = raw.charCodeAt(pos);
      if (next === 0x5d) {
        pos++;
        return arr;
      }
      if (next !== 0x2c) throw new StrictJsonError("MALFORMED_JSON_ARGS", `expected ',' or ']' at offset ${pos}`);
      pos++;
    }
  };

  const parseObject = (depth: number): Record<string, unknown> => {
    pos++; // '{'
    skipWs();
    const obj: Record<string, unknown> = {};
    const seen = new Set<string>();
    if (pos < len && raw.charCodeAt(pos) === 0x7d) {
      pos++;
      return obj;
    }
    while (true) {
      skipWs();
      const key = parseString();
      if (FORBIDDEN_JSON_KEYS.has(key)) {
        throw new StrictJsonError("FORBIDDEN_ARG_KEY", `forbidden object key "${key}"`);
      }
      if (seen.has(key)) {
        throw new StrictJsonError("DUPLICATE_JSON_KEY", `duplicate object key "${key}"`);
      }
      seen.add(key);
      skipWs();
      if (pos >= len || raw.charCodeAt(pos) !== 0x3a) {
        throw new StrictJsonError("MALFORMED_JSON_ARGS", `expected ':' after key "${key}"`);
      }
      pos++;
      obj[key] = parseValue(depth);
      skipWs();
      if (pos >= len) throw new StrictJsonError("MALFORMED_JSON_ARGS", "unterminated JSON object");
      const next = raw.charCodeAt(pos);
      if (next === 0x7d) {
        pos++;
        return obj;
      }
      if (next !== 0x2c) throw new StrictJsonError("MALFORMED_JSON_ARGS", `expected ',' or '}' at offset ${pos}`);
      pos++;
    }
  };

  try {
    skipWs();
    if (pos >= len) return { ok: false, code: "MALFORMED_JSON_ARGS", detail: "empty JSON arguments" };
    if (raw.charCodeAt(pos) !== 0x7b) {
      // Still parse to distinguish syntax errors from valid non-object JSON.
      parseValue(0);
      skipWs();
      if (pos !== len) {
        return { ok: false, code: "MALFORMED_JSON_ARGS", detail: `trailing characters at offset ${pos}` };
      }
      return { ok: false, code: "ARGUMENTS_NOT_OBJECT", detail: "tool arguments must decode to a JSON object" };
    }
    const obj = parseObject(1);
    skipWs();
    if (pos !== len) {
      return { ok: false, code: "MALFORMED_JSON_ARGS", detail: `trailing characters at offset ${pos}` };
    }
    return { ok: true, value: obj };
  } catch (err) {
    if (err instanceof StrictJsonError) return { ok: false, code: err.code, detail: err.message };
    return { ok: false, code: "MALFORMED_JSON_ARGS", detail: err instanceof Error ? err.message : String(err) };
  }
}

// ---------------------------------------------------------------- policy & state

export type GrokVerdict = "Allow" | "HoldForHuman" | "Deny";

export interface GrokAssetCap {
  perCall: bigint;
  window: bigint;
  windowMs: number;
  daily?: bigint;
  holdAbove?: bigint;
}

export interface GrokToolSpendConfig {
  /** Fixed asset symbol or mint (e.g. "SOL"). Mutually complementary with assetField. */
  asset?: string;
  /** Argument key holding the asset symbol/mint. */
  assetField?: string;
  /** Fallback asset if assetField is omitted in arguments. */
  defaultAsset?: string;
  /** Argument key holding the spend amount (base-10 integer string). */
  amountField: string;
  /** Argument key holding the recipient address/identifier. */
  recipientField?: string;
  /** Require recipient to be a valid base58 Solana public key. */
  requireBase58Recipient?: boolean;
  /** Allow non-negative safe JS integers in addition to decimal strings. Defaults to false. */
  allowSafeIntegerAmount?: boolean;
}

export interface GrokToolRule {
  requiredArgs?: readonly string[];
  allowedArgs?: readonly string[];
  allowAdditionalArgs?: boolean;
  spend?: GrokToolSpendConfig;
  idempotencyKeyField?: string;
  requireIdempotencyKey?: boolean;
  alwaysHold?: boolean;
}

export interface GrokToolPolicy {
  allowedTools: ReadonlyMap<string, GrokToolRule>;
  caps: ReadonlyMap<string, GrokAssetCap>;
  recipientAllowlist: ReadonlySet<string> | undefined;
  unknownRecipient: "deny" | "hold";
  requireIdempotencyKey: boolean;
  idempotencyKeyField: string;
  deduplicateToolCallIds: boolean;
  maxToolCallsPerResponse: number;
  maxArgumentsBytes: number;
  atomicBatch: boolean;
  blockSecretExfiltration: boolean;
}

export interface GrokAssetCapInput {
  perCall: string;
  window: string;
  windowMs: number;
  daily?: string;
  holdAbove?: string;
}

export interface GrokToolPolicyInput {
  allowedTools: Record<string, GrokToolRule>;
  caps?: Record<string, GrokAssetCapInput>;
  recipientAllowlist?: readonly string[];
  unknownRecipient?: "deny" | "hold";
  requireIdempotencyKey?: boolean;
  idempotencyKeyField?: string;
  deduplicateToolCallIds?: boolean;
  maxToolCallsPerResponse?: number;
  maxArgumentsBytes?: number;
  atomicBatch?: boolean;
  blockSecretExfiltration?: boolean;
}

export class GrokPolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GrokPolicyError";
  }
}

const KNOWN_POLICY_KEYS = new Set([
  "allowedTools",
  "caps",
  "recipientAllowlist",
  "unknownRecipient",
  "requireIdempotencyKey",
  "idempotencyKeyField",
  "deduplicateToolCallIds",
  "maxToolCallsPerResponse",
  "maxArgumentsBytes",
  "atomicBatch",
  "blockSecretExfiltration",
]);

const KNOWN_RULE_KEYS = new Set([
  "requiredArgs",
  "allowedArgs",
  "allowAdditionalArgs",
  "spend",
  "idempotencyKeyField",
  "requireIdempotencyKey",
  "alwaysHold",
]);

const KNOWN_SPEND_KEYS = new Set([
  "asset",
  "assetField",
  "defaultAsset",
  "amountField",
  "recipientField",
  "requireBase58Recipient",
  "allowSafeIntegerAmount",
]);

const KNOWN_CAP_KEYS = new Set(["perCall", "window", "windowMs", "daily", "holdAbove"]);

function assertKnownKeys(obj: Record<string, unknown>, known: ReadonlySet<string>, scope: string): void {
  for (const k of Object.keys(obj)) {
    if (!known.has(k)) throw new GrokPolicyError(`unknown ${scope} field "${k}"`);
  }
}

function parsePolicyAmount(v: unknown, what: string): bigint {
  if (typeof v !== "string" || !DECIMAL_UINT.test(v)) {
    throw new GrokPolicyError(`${what} must be a base-10 integer string (got ${JSON.stringify(v)})`);
  }
  const n = BigInt(v);
  if (n > U64_MAX) throw new GrokPolicyError(`${what} exceeds u64`);
  return n;
}

function parsePolicyInt(v: unknown, what: string, fallback: number): number {
  if (v === undefined) return fallback;
  if (!Number.isSafeInteger(v) || (v as number) <= 0) {
    throw new GrokPolicyError(`${what} must be a positive integer`);
  }
  return v as number;
}

/** Parse and strictly validate a Grok tool-call policy object. Unknown fields fail loudly. */
export function parseGrokToolPolicy(json: unknown): GrokToolPolicy {
  if (!isPlainObject(json)) throw new GrokPolicyError("grok policy must be a plain object");
  assertKnownKeys(json, KNOWN_POLICY_KEYS, "grok policy");

  if (!isPlainObject(json.allowedTools)) {
    throw new GrokPolicyError("allowedTools must be an object mapping tool names to rules");
  }
  const allowedTools = new Map<string, GrokToolRule>();
  for (const [name, rawRule] of Object.entries(json.allowedTools)) {
    if (name.trim().length === 0) throw new GrokPolicyError("tool name must be non-empty");
    if (!isPlainObject(rawRule)) throw new GrokPolicyError(`allowedTools.${name} must be an object`);
    assertKnownKeys(rawRule, KNOWN_RULE_KEYS, `allowedTools.${name}`);
    const rule: GrokToolRule = {};
    if (rawRule.requiredArgs !== undefined) {
      if (!Array.isArray(rawRule.requiredArgs) || !rawRule.requiredArgs.every((s) => typeof s === "string" && s.length > 0)) {
        throw new GrokPolicyError(`allowedTools.${name}.requiredArgs must be an array of non-empty strings`);
      }
      rule.requiredArgs = [...rawRule.requiredArgs];
    }
    if (rawRule.allowedArgs !== undefined) {
      if (!Array.isArray(rawRule.allowedArgs) || !rawRule.allowedArgs.every((s) => typeof s === "string" && s.length > 0)) {
        throw new GrokPolicyError(`allowedTools.${name}.allowedArgs must be an array of non-empty strings`);
      }
      rule.allowedArgs = [...rawRule.allowedArgs];
    }
    if (rawRule.allowAdditionalArgs !== undefined) {
      if (typeof rawRule.allowAdditionalArgs !== "boolean") {
        throw new GrokPolicyError(`allowedTools.${name}.allowAdditionalArgs must be a boolean`);
      }
      rule.allowAdditionalArgs = rawRule.allowAdditionalArgs;
    }
    if (rawRule.idempotencyKeyField !== undefined) {
      if (typeof rawRule.idempotencyKeyField !== "string" || rawRule.idempotencyKeyField.length === 0) {
        throw new GrokPolicyError(`allowedTools.${name}.idempotencyKeyField must be a non-empty string`);
      }
      rule.idempotencyKeyField = rawRule.idempotencyKeyField;
    }
    if (rawRule.requireIdempotencyKey !== undefined) {
      if (typeof rawRule.requireIdempotencyKey !== "boolean") {
        throw new GrokPolicyError(`allowedTools.${name}.requireIdempotencyKey must be a boolean`);
      }
      rule.requireIdempotencyKey = rawRule.requireIdempotencyKey;
    }
    if (rawRule.alwaysHold !== undefined) {
      if (typeof rawRule.alwaysHold !== "boolean") {
        throw new GrokPolicyError(`allowedTools.${name}.alwaysHold must be a boolean`);
      }
      rule.alwaysHold = rawRule.alwaysHold;
    }
    if (rawRule.spend !== undefined) {
      if (!isPlainObject(rawRule.spend)) throw new GrokPolicyError(`allowedTools.${name}.spend must be an object`);
      assertKnownKeys(rawRule.spend, KNOWN_SPEND_KEYS, `allowedTools.${name}.spend`);
      if (typeof rawRule.spend.amountField !== "string" || rawRule.spend.amountField.length === 0) {
        throw new GrokPolicyError(`allowedTools.${name}.spend.amountField must be a non-empty string`);
      }
      if (rawRule.spend.asset !== undefined) {
        if (typeof rawRule.spend.asset !== "string" || rawRule.spend.asset.trim().length === 0) {
          throw new GrokPolicyError(`allowedTools.${name}.spend.asset must be a non-empty string`);
        }
      }
      if (rawRule.spend.assetField !== undefined) {
        if (typeof rawRule.spend.assetField !== "string" || rawRule.spend.assetField.trim().length === 0) {
          throw new GrokPolicyError(`allowedTools.${name}.spend.assetField must be a non-empty string`);
        }
      }
      const hasAsset = typeof rawRule.spend.asset === "string";
      const hasAssetField = typeof rawRule.spend.assetField === "string";
      if (!hasAsset && !hasAssetField) {
        throw new GrokPolicyError(`allowedTools.${name}.spend requires either asset or assetField`);
      }
      const spend: GrokToolSpendConfig = { amountField: rawRule.spend.amountField };
      if (hasAsset) spend.asset = rawRule.spend.asset as string;
      if (hasAssetField) spend.assetField = rawRule.spend.assetField as string;
      if (rawRule.spend.defaultAsset !== undefined) {
        if (typeof rawRule.spend.defaultAsset !== "string" || rawRule.spend.defaultAsset.trim().length === 0) {
          throw new GrokPolicyError(`allowedTools.${name}.spend.defaultAsset must be a non-empty string`);
        }
        spend.defaultAsset = rawRule.spend.defaultAsset;
      }
      if (rawRule.spend.recipientField !== undefined) {
        if (typeof rawRule.spend.recipientField !== "string" || rawRule.spend.recipientField.trim().length === 0) {
          throw new GrokPolicyError(`allowedTools.${name}.spend.recipientField must be a non-empty string`);
        }
        spend.recipientField = rawRule.spend.recipientField;
      }
      if (rawRule.spend.requireBase58Recipient !== undefined) {
        if (typeof rawRule.spend.requireBase58Recipient !== "boolean") {
          throw new GrokPolicyError(`allowedTools.${name}.spend.requireBase58Recipient must be a boolean`);
        }
        spend.requireBase58Recipient = rawRule.spend.requireBase58Recipient;
      }
      if (rawRule.spend.allowSafeIntegerAmount !== undefined) {
        if (typeof rawRule.spend.allowSafeIntegerAmount !== "boolean") {
          throw new GrokPolicyError(`allowedTools.${name}.spend.allowSafeIntegerAmount must be a boolean`);
        }
        spend.allowSafeIntegerAmount = rawRule.spend.allowSafeIntegerAmount;
      }
      rule.spend = spend;
    }
    allowedTools.set(name, rule);
  }

  const caps = new Map<string, GrokAssetCap>();
  if (json.caps !== undefined) {
    if (!isPlainObject(json.caps)) throw new GrokPolicyError("caps must be an object");
    for (const [asset, rawCap] of Object.entries(json.caps)) {
      if (asset.trim().length === 0) throw new GrokPolicyError("cap asset key must be non-empty");
      if (!isPlainObject(rawCap)) throw new GrokPolicyError(`caps.${asset} must be an object`);
      assertKnownKeys(rawCap, KNOWN_CAP_KEYS, `caps.${asset}`);
      const perCall = parsePolicyAmount(rawCap.perCall, `caps.${asset}.perCall`);
      const window = parsePolicyAmount(rawCap.window, `caps.${asset}.window`);
      const windowMs = parsePolicyInt(rawCap.windowMs, `caps.${asset}.windowMs`, HOUR_MS);
      if (perCall > window) {
        throw new GrokPolicyError(`caps.${asset}: expected perCall <= window`);
      }
      const parsedCap: GrokAssetCap = { perCall, window, windowMs };
      if (rawCap.daily !== undefined) {
        const daily = parsePolicyAmount(rawCap.daily, `caps.${asset}.daily`);
        if (window > daily) throw new GrokPolicyError(`caps.${asset}: expected window <= daily`);
        parsedCap.daily = daily;
      }
      if (rawCap.holdAbove !== undefined) {
        parsedCap.holdAbove = parsePolicyAmount(rawCap.holdAbove, `caps.${asset}.holdAbove`);
      }
      caps.set(asset, parsedCap);
    }
  }

  let recipientAllowlist: Set<string> | undefined;
  if (json.recipientAllowlist !== undefined) {
    if (!Array.isArray(json.recipientAllowlist) || !json.recipientAllowlist.every((r) => typeof r === "string" && r.length > 0)) {
      throw new GrokPolicyError("recipientAllowlist must be an array of non-empty strings");
    }
    recipientAllowlist = new Set(json.recipientAllowlist);
  }

  const unknownRecipient = json.unknownRecipient ?? "deny";
  if (unknownRecipient !== "deny" && unknownRecipient !== "hold") {
    throw new GrokPolicyError('unknownRecipient must be "deny" or "hold"');
  }

  const idempotencyKeyField = json.idempotencyKeyField ?? "idempotencyKey";
  if (typeof idempotencyKeyField !== "string" || idempotencyKeyField.length === 0) {
    throw new GrokPolicyError("idempotencyKeyField must be a non-empty string");
  }

  return {
    allowedTools,
    caps,
    recipientAllowlist,
    unknownRecipient,
    requireIdempotencyKey: json.requireIdempotencyKey === true,
    idempotencyKeyField,
    deduplicateToolCallIds: json.deduplicateToolCallIds !== false,
    maxToolCallsPerResponse: parsePolicyInt(json.maxToolCallsPerResponse, "maxToolCallsPerResponse", DEFAULT_MAX_TOOL_CALLS),
    maxArgumentsBytes: parsePolicyInt(json.maxArgumentsBytes, "maxArgumentsBytes", DEFAULT_MAX_ARGS_BYTES),
    atomicBatch: json.atomicBatch !== false,
    blockSecretExfiltration: json.blockSecretExfiltration !== false,
  };
}

/**
 * Derive a GrokToolPolicy from an existing OpenGuard Solana Policy so spend caps
 * and recipient allowlists stay defined in one place.
 */
export function grokPolicyFromSolanaPolicy(
  solanaPolicy: Policy,
  allowedTools: Record<string, GrokToolRule>,
  overrides: Omit<Partial<GrokToolPolicyInput>, "allowedTools" | "caps" | "recipientAllowlist"> = {},
): GrokToolPolicy {
  const caps: Record<string, GrokAssetCapInput> = {};
  for (const [asset, c] of solanaPolicy.caps) {
    caps[asset] = {
      perCall: c.perTx.toString(),
      window: c.hourly.toString(),
      windowMs: HOUR_MS,
      daily: c.daily.toString(),
      holdAbove: c.holdAbove.toString(),
    };
  }
  const input: GrokToolPolicyInput = {
    allowedTools,
    caps,
    unknownRecipient: overrides.unknownRecipient ?? (solanaPolicy.unknownRecipient === "hold" ? "hold" : "deny"),
    ...overrides,
  };
  if (solanaPolicy.recipientAllowlist !== undefined) {
    input.recipientAllowlist = [...solanaPolicy.recipientAllowlist];
  }
  return parseGrokToolPolicy(input);
}

// ---------------------------------------------------------------- guard state

export interface GrokSpendRecord {
  ts: number;
  sessionId: string;
  asset: string;
  amount: bigint;
  toolCallId: string;
  toolName: string;
  idempotencyKey?: string;
}

export class GrokGuardState {
  private spends: GrokSpendRecord[] = [];
  private idempotencyKeys = new Map<string, number>();
  private toolCallIds = new Map<string, number>();

  usage(asset: string, now: number, windowMs: number): { window: bigint; daily: bigint } {
    if (!Number.isSafeInteger(now) || now < 0) {
      throw new RangeError("now must be a non-negative safe integer timestamp");
    }
    let window = 0n;
    let daily = 0n;
    for (const entry of this.spends) {
      if (entry.asset !== asset) continue;
      const age = now - entry.ts;
      if (age < 0) continue;
      if (age < windowMs) window += entry.amount;
      if (age < DAY_MS) daily += entry.amount;
    }
    return { window, daily };
  }

  recordSpend(record: GrokSpendRecord): void {
    this.spends.push(record);
  }

  hasIdempotencyKey(scopedKey: string): boolean {
    return this.idempotencyKeys.has(scopedKey);
  }

  consumeIdempotencyKey(scopedKey: string, now: number): void {
    this.idempotencyKeys.set(scopedKey, now);
  }

  hasToolCallId(toolCallId: string): boolean {
    return this.toolCallIds.has(toolCallId);
  }

  consumeToolCallId(toolCallId: string, now: number): void {
    this.toolCallIds.set(toolCallId, now);
  }

  prune(now: number, maxWindowMs: number = DAY_MS): void {
    if (!Number.isSafeInteger(now) || now < 0) {
      throw new RangeError("now must be a non-negative safe integer timestamp");
    }
    const keepMs = Math.max(DAY_MS, maxWindowMs);
    this.spends = this.spends.filter((e) => now - e.ts < keepMs);
  }
}

// ---------------------------------------------------------------- tool-call firewall

export interface GrokReason {
  code: string;
  detail: string;
}

export interface GrokToolCallDecision {
  choiceIndex: number;
  toolCallId: string;
  toolName: string;
  verdict: GrokVerdict;
  reasons: GrokReason[];
  argsHash: string;
  args?: Record<string, unknown>;
  spend?: { asset: string; amount: string };
  recipient?: string;
  idempotencyKey?: string;
  audit: { seq: number; hash: string };
}

export interface GrokAuditReceipt {
  receiptVersion: typeof GROK_RECEIPT_VERSION;
  receiptHash: string;
  sessionId: string;
  responseId: string | null;
  model: string | null;
  verdict: GrokVerdict;
  allowed: boolean;
  committed: boolean;
  dryRun: boolean;
  evaluatedAt: number;
  evaluatedInUs: number;
  toolCallCount: number;
  allowCount: number;
  holdCount: number;
  denyCount: number;
  audit: { seq: number; hash: string };
  chainHead: string;
}

export interface GrokGuardResult {
  allowed: boolean;
  verdict: GrokVerdict;
  committed: boolean;
  dryRun: boolean;
  reasons: GrokReason[];
  decisions: GrokToolCallDecision[];
  allowedCalls: GrokToolCallDecision[];
  heldCalls: GrokToolCallDecision[];
  deniedCalls: GrokToolCallDecision[];
  receipt: GrokAuditReceipt;
}

export interface GrokGuardOptions {
  /** Session identifier scoped to replay/idempotency keys and audit entries. Defaults to "default". */
  sessionId?: string;
  /** Persistent or shared rolling-window + replay state across model turns. */
  state?: GrokGuardState;
  /** Hash-chained AuditLog receiving every tool-call and batch receipt. */
  audit?: AuditLog;
  /** Evaluate without mutating state (still appends a dry_run audit entry). */
  dryRun?: boolean;
  /** Injectable clock for deterministic tests. Defaults to Date.now. */
  clock?: () => number;
  /** Additional secret strings to detect/block and scrub from receipts. */
  knownSecrets?: readonly string[];
}

function sha256Hex(data: string): string {
  return createHash("sha256").update(data).digest("hex");
}

function parseCallAmount(raw: unknown, allowSafeInt: boolean): bigint | undefined {
  if (typeof raw === "string") {
    if (!DECIMAL_UINT.test(raw)) return undefined;
    const n = BigInt(raw);
    return n <= U64_MAX ? n : undefined;
  }
  if (allowSafeInt && typeof raw === "number" && Number.isSafeInteger(raw) && raw >= 0) {
    return BigInt(raw);
  }
  return undefined;
}

function isValidGrokPolicy(p: unknown): p is GrokToolPolicy {
  return (
    typeof p === "object" &&
    p !== null &&
    (p as GrokToolPolicy).allowedTools instanceof Map &&
    (p as GrokToolPolicy).caps instanceof Map
  );
}

interface PendingCommit {
  toolCallId: string;
  scopedIdempotencyKey?: string;
  spend?: GrokSpendRecord;
}

/**
 * Fail-closed Grok tool-call interceptor.
 *
 * Inspects every `tool_calls` entry in an xAI chat completion response before
 * execution. Any malformed envelope, invalid or duplicate-key JSON argument,
 * unknown tool, unknown recipient, spend-cap breach, replay/idempotency reuse,
 * or secret exfiltration attempt is denied and recorded in a hash-chained audit
 * receipt.
 */
export function guardGrokToolCalls(
  response: unknown,
  policy: GrokToolPolicy,
  options: GrokGuardOptions = {},
): GrokGuardResult {
  const startedAt = process.hrtime.bigint();
  const clock = options.clock ?? Date.now;
  const now = clock();
  const dryRun = options.dryRun === true;
  const sessionId = typeof options.sessionId === "string" && options.sessionId.trim().length > 0
    ? options.sessionId
    : "default";
  const state = options.state ?? new GrokGuardState();
  const audit = options.audit ?? new AuditLog();
  const knownSecrets = options.knownSecrets ?? [];
  const scrub = (s: string) => redactSecrets(s, knownSecrets);

  const finalize = (
    verdict: GrokVerdict,
    committed: boolean,
    topReasons: GrokReason[],
    decisions: GrokToolCallDecision[],
    responseId: string | null,
    model: string | null,
    atomicBlock: boolean,
  ): GrokGuardResult => {
    const allowed = verdict === "Allow";
    const allowedCalls = atomicBlock && !allowed ? [] : decisions.filter((d) => d.verdict === "Allow");
    const heldCalls = decisions.filter((d) => d.verdict === "HoldForHuman");
    const deniedCalls = decisions.filter((d) => d.verdict === "Deny");

    const receiptPayload = {
      receiptVersion: GROK_RECEIPT_VERSION,
      sessionId,
      responseId,
      model,
      verdict,
      allowed,
      committed,
      dryRun,
      evaluatedAt: now,
      toolCalls: decisions.map((d) => ({
        choiceIndex: d.choiceIndex,
        toolCallId: d.toolCallId,
        toolName: d.toolName,
        verdict: d.verdict,
        reasons: d.reasons.map((r) => r.code),
        argsHash: d.argsHash,
        spend: d.spend ?? null,
        recipient: d.recipient ?? null,
        idempotencyKey: d.idempotencyKey ?? null,
      })),
    };
    const receiptHash = sha256Hex(canonicalize(receiptPayload));
    const evaluatedInUs = Number((process.hrtime.bigint() - startedAt) / 1_000n);
    const batchAudit = audit.append(
      {
        type: dryRun ? "grok.guard.dry_run" : "grok.guard",
        sessionId,
        responseId,
        model,
        verdict,
        allowed,
        committed,
        receiptHash,
        reasons: topReasons.map((r) => r.code),
        toolCallCount: decisions.length,
        allowCount: decisions.filter((d) => d.verdict === "Allow").length,
        holdCount: heldCalls.length,
        denyCount: deniedCalls.length,
      },
      now,
    );

    const receipt: GrokAuditReceipt = {
      receiptVersion: GROK_RECEIPT_VERSION,
      receiptHash,
      sessionId,
      responseId,
      model,
      verdict,
      allowed,
      committed,
      dryRun,
      evaluatedAt: now,
      evaluatedInUs,
      toolCallCount: decisions.length,
      allowCount: decisions.filter((d) => d.verdict === "Allow").length,
      holdCount: heldCalls.length,
      denyCount: deniedCalls.length,
      audit: { seq: batchAudit.seq, hash: batchAudit.hash },
      chainHead: audit.head(),
    };

    return {
      allowed,
      verdict,
      committed,
      dryRun,
      reasons: topReasons,
      decisions,
      allowedCalls,
      heldCalls,
      deniedCalls,
      receipt,
    };
  };

  if (!isValidGrokPolicy(policy)) {
    return finalize(
      "Deny",
      false,
      [{ code: "INVALID_POLICY", detail: "policy must be created via parseGrokToolPolicy()" }],
      [],
      null,
      null,
      true,
    );
  }

  if (!isPlainObject(response) || !Array.isArray(response.choices) || response.choices.length === 0) {
    return finalize(
      "Deny",
      false,
      [{ code: "MALFORMED_RESPONSE", detail: "completion response must be an object with a non-empty choices array" }],
      [],
      null,
      null,
      policy.atomicBatch,
    );
  }

  const responseId = typeof response.id === "string" ? response.id : null;
  const model = typeof response.model === "string" ? response.model : null;

  // Collect all tool calls across every choice.
  const rawCalls: { choiceIndex: number; raw: unknown }[] = [];
  for (const [choiceIndex, choice] of response.choices.entries()) {
    if (!isPlainObject(choice)) {
      return finalize(
        "Deny",
        false,
        [{ code: "MALFORMED_RESPONSE", detail: `choices[${choiceIndex}] must be an object` }],
        [],
        responseId,
        model,
        policy.atomicBatch,
      );
    }
    const msg = choice.message;
    if (msg === undefined || msg === null) continue;
    if (!isPlainObject(msg)) {
      return finalize(
        "Deny",
        false,
        [{ code: "MALFORMED_RESPONSE", detail: `choices[${choiceIndex}].message must be an object` }],
        [],
        responseId,
        model,
        policy.atomicBatch,
      );
    }
    if (msg.tool_calls === undefined || msg.tool_calls === null) continue;
    if (!Array.isArray(msg.tool_calls)) {
      return finalize(
        "Deny",
        false,
        [{ code: "MALFORMED_RESPONSE", detail: `choices[${choiceIndex}].message.tool_calls must be an array` }],
        [],
        responseId,
        model,
        policy.atomicBatch,
      );
    }
    for (const tc of msg.tool_calls) {
      rawCalls.push({ choiceIndex, raw: tc });
    }
  }

  if (rawCalls.length > policy.maxToolCallsPerResponse) {
    return finalize(
      "Deny",
      false,
      [
        {
          code: "TOO_MANY_TOOL_CALLS",
          detail: `response contains ${rawCalls.length} tool calls (limit ${policy.maxToolCallsPerResponse})`,
        },
      ],
      [],
      responseId,
      model,
      policy.atomicBatch,
    );
  }

  if (rawCalls.length === 0) {
    return finalize("Allow", false, [], [], responseId, model, policy.atomicBatch);
  }

  const decisions: GrokToolCallDecision[] = [];
  const pendingCommits: { decision: GrokToolCallDecision; commit: PendingCommit }[] = [];
  const batchSpend = new Map<string, bigint>();
  const batchIdempotencyKeys = new Set<string>();
  const batchToolCallIds = new Set<string>();

  for (const [idx, item] of rawCalls.entries()) {
    const deny: GrokReason[] = [];
    const hold: GrokReason[] = [];
    const raw = item.raw;

    let toolCallId = `invalid-${idx}`;
    let toolName = "<unknown>";
    let rawArgs = "";
    let parsedArgs: Record<string, unknown> | undefined;
    let argsHash = sha256Hex("");
    let spendInfo: { asset: string; amount: string } | undefined;
    let spendBigInt: bigint | undefined;
    let recipient: string | undefined;
    let idempotencyKey: string | undefined;
    let secretBlocked = false;

    if (!isPlainObject(raw)) {
      deny.push({ code: "MALFORMED_TOOL_CALL", detail: "tool_call entry must be an object" });
    } else {
      if (typeof raw.id === "string" && raw.id.trim().length > 0) {
        toolCallId = raw.id;
      } else {
        deny.push({ code: "MALFORMED_TOOL_CALL", detail: "tool_call.id must be a non-empty string" });
      }
      if (raw.type !== "function") {
        deny.push({ code: "MALFORMED_TOOL_CALL", detail: `unsupported tool_call.type: ${String(raw.type)}` });
      }
      if (!isPlainObject(raw.function)) {
        deny.push({ code: "MALFORMED_TOOL_CALL", detail: "tool_call.function must be an object" });
      } else {
        if (typeof raw.function.name === "string" && raw.function.name.trim().length > 0) {
          toolName = raw.function.name;
        } else {
          deny.push({ code: "MALFORMED_TOOL_CALL", detail: "tool_call.function.name must be a non-empty string" });
        }
        if (typeof raw.function.arguments === "string") {
          rawArgs = raw.function.arguments;
          argsHash = sha256Hex(rawArgs);
        } else {
          deny.push({ code: "MALFORMED_JSON_ARGS", detail: "tool_call.function.arguments must be a JSON string" });
        }
      }
    }

    // 1. Replay check on tool_call.id.
    if (policy.deduplicateToolCallIds && toolCallId !== `invalid-${idx}`) {
      if (state.hasToolCallId(toolCallId) || batchToolCallIds.has(toolCallId)) {
        deny.push({ code: "REPLAY_TOOL_CALL_ID", detail: `tool_call.id "${scrub(toolCallId)}" was already seen` });
      }
      batchToolCallIds.add(toolCallId);
    }

    // 2. Secret exfiltration check on raw arguments before parsing or echoing.
    if (policy.blockSecretExfiltration && rawArgs.length > 0 && containsSecret(rawArgs, knownSecrets)) {
      secretBlocked = true;
      deny.push({
        code: "SECRET_EXFILTRATION_BLOCKED",
        detail: "tool arguments contain a credential or API key pattern",
      });
    }

    // 3. Tool allowlist.
    const rule = toolName !== "<unknown>" ? policy.allowedTools.get(toolName) : undefined;
    if (toolName !== "<unknown>" && !rule) {
      deny.push({ code: "UNKNOWN_TOOL", detail: `tool "${scrub(toolName)}" is not on the allowlist` });
    }

    // 4. Strict JSON argument parsing (and post-unescape secret check to block \uXXXX evasion).
    if (typeof rawArgs === "string" && deny.every((r) => r.code !== "MALFORMED_JSON_ARGS")) {
      const parsed = parseStrictJsonObject(rawArgs, policy.maxArgumentsBytes);
      if (!parsed.ok) {
        deny.push({ code: parsed.code, detail: scrub(parsed.detail) });
      } else {
        parsedArgs = parsed.value;
        const canonicalArgs = canonicalize(parsedArgs);
        argsHash = sha256Hex(canonicalArgs);
        if (policy.blockSecretExfiltration && !secretBlocked && containsSecret(canonicalArgs, knownSecrets)) {
          secretBlocked = true;
          deny.push({
            code: "SECRET_EXFILTRATION_BLOCKED",
            detail: "tool arguments contain a credential or API key pattern",
          });
        }
      }
    }

    // 5. Rule-specific argument, idempotency, recipient, and spend checks.
    if (rule && parsedArgs) {
      const hasArg = (k: string) => Object.prototype.hasOwnProperty.call(parsedArgs, k);
      if (rule.requiredArgs) {
        for (const reqKey of rule.requiredArgs) {
          if (!hasArg(reqKey) || parsedArgs[reqKey] === undefined || parsedArgs[reqKey] === null) {
            deny.push({ code: "MISSING_ARGUMENT", detail: `missing required argument "${reqKey}"` });
          }
        }
      }

      if (rule.allowedArgs && rule.allowAdditionalArgs !== true) {
        const allowedSet = new Set(rule.allowedArgs);
        for (const argKey of Object.keys(parsedArgs)) {
          if (!allowedSet.has(argKey)) {
            deny.push({ code: "UNKNOWN_ARGUMENT", detail: `unexpected argument "${scrub(argKey)}"` });
          }
        }
      }

      // Idempotency key validation and replay protection.
      const idemField = rule.idempotencyKeyField ?? policy.idempotencyKeyField;
      const requireIdem = rule.requireIdempotencyKey ?? policy.requireIdempotencyKey;
      const rawIdem = hasArg(idemField) ? parsedArgs[idemField] : undefined;
      if (rawIdem !== undefined) {
        if (typeof rawIdem !== "string" || rawIdem.trim().length === 0) {
          deny.push({ code: "INVALID_IDEMPOTENCY_KEY", detail: `${idemField} must be a non-empty string` });
        } else {
          idempotencyKey = rawIdem.trim();
          const scopedKey = `${sessionId}:${toolName}:${idempotencyKey}`;
          if (state.hasIdempotencyKey(scopedKey) || batchIdempotencyKeys.has(scopedKey)) {
            deny.push({
              code: "REPLAY_IDEMPOTENCY_KEY",
              detail: `idempotency key "${scrub(idempotencyKey)}" was already used`,
            });
          } else {
            batchIdempotencyKeys.add(scopedKey);
          }
        }
      } else if (requireIdem) {
        deny.push({
          code: "IDEMPOTENCY_KEY_REQUIRED",
          detail: `tool "${toolName}" requires a non-empty "${idemField}" argument`,
        });
      }

      // Recipient & spend checks for value-moving tools.
      if (rule.spend) {
        const sc = rule.spend;

        // Recipient allowlist enforcement.
        if (sc.recipientField) {
          const rawRecip = hasArg(sc.recipientField) ? parsedArgs[sc.recipientField] : undefined;
          if (typeof rawRecip !== "string" || rawRecip.trim().length === 0) {
            deny.push({
              code: "INVALID_RECIPIENT",
              detail: `${sc.recipientField} must be a non-empty string`,
            });
          } else {
            recipient = rawRecip.trim();
            if (sc.requireBase58Recipient && !isPubkey(recipient)) {
              deny.push({
                code: "INVALID_RECIPIENT",
                detail: `recipient "${scrub(recipient)}" is not a valid base58 Solana public key`,
              });
            } else if (policy.recipientAllowlist !== undefined && !policy.recipientAllowlist.has(recipient)) {
              const detail = `recipient "${scrub(recipient)}" is not on the allowlist`;
              if (policy.unknownRecipient === "hold") {
                hold.push({ code: "HOLD_RECIPIENT", detail });
              } else {
                deny.push({ code: "UNKNOWN_RECIPIENT", detail });
              }
            }
          }
        }

        // Asset resolution.
        let asset: string | undefined = sc.asset;
        if (sc.assetField) {
          const rawAsset = hasArg(sc.assetField) ? parsedArgs[sc.assetField] : undefined;
          if (rawAsset === undefined && sc.defaultAsset !== undefined) {
            asset = sc.defaultAsset;
          } else if (typeof rawAsset === "string" && rawAsset.trim().length > 0) {
            asset = rawAsset.trim();
          } else {
            deny.push({ code: "INVALID_ASSET", detail: `${sc.assetField} must be a non-empty string` });
          }
        }

        // Amount parsing (BigInt only — rejects floats, negatives, scientific notation, > u64).
        const rawAmount = hasArg(sc.amountField) ? parsedArgs[sc.amountField] : undefined;
        const parsedAmt = parseCallAmount(rawAmount, sc.allowSafeIntegerAmount === true);
        if (parsedAmt === undefined) {
          deny.push({
            code: "INVALID_AMOUNT",
            detail: `${sc.amountField} must be a base-10 non-negative integer string within u64`,
          });
        } else if (asset !== undefined) {
          spendBigInt = parsedAmt;
          spendInfo = { asset, amount: parsedAmt.toString() };
          const cap = policy.caps.get(asset);
          if (!cap) {
            deny.push({ code: "UNCAPPED_ASSET", detail: `no spend cap configured for asset "${scrub(asset)}"` });
          } else {
            const used = state.usage(asset, now, cap.windowMs);
            const inBatch = batchSpend.get(asset) ?? 0n;
            if (parsedAmt > cap.perCall) {
              deny.push({
                code: "CAP_PER_CALL",
                detail: `${asset} ${parsedAmt} exceeds per-call cap ${cap.perCall}`,
              });
            } else if (used.window + inBatch + parsedAmt > cap.window) {
              deny.push({
                code: "CAP_WINDOW",
                detail: `${asset} rolling window spend would reach ${used.window + inBatch + parsedAmt} (cap ${cap.window})`,
              });
            } else if (cap.daily !== undefined && used.daily + inBatch + parsedAmt > cap.daily) {
              deny.push({
                code: "CAP_DAILY",
                detail: `${asset} rolling 24h spend would reach ${used.daily + inBatch + parsedAmt} (cap ${cap.daily})`,
              });
            } else if (cap.holdAbove !== undefined && parsedAmt > cap.holdAbove) {
              hold.push({
                code: "HOLD_AMOUNT",
                detail: `${asset} ${parsedAmt} exceeds auto-approve threshold ${cap.holdAbove}`,
              });
            }
          }
        }
      }

      if (rule.alwaysHold) {
        hold.push({ code: "HOLD_REQUIRED", detail: `tool "${toolName}" requires human approval` });
      }
    }

    const callVerdict: GrokVerdict = deny.length > 0 ? "Deny" : hold.length > 0 ? "HoldForHuman" : "Allow";
    const callReasons = deny.length > 0 ? deny : hold;

    if (callVerdict !== "Deny" && spendInfo && spendBigInt !== undefined) {
      batchSpend.set(spendInfo.asset, (batchSpend.get(spendInfo.asset) ?? 0n) + spendBigInt);
    }

    const entry = audit.append(
      {
        type: dryRun ? "grok.tool_call.dry_run" : "grok.tool_call",
        sessionId,
        responseId,
        choiceIndex: item.choiceIndex,
        toolCallId: scrub(toolCallId),
        toolName: scrub(toolName),
        verdict: callVerdict,
        reasons: callReasons.map((r) => r.code),
        argsHash,
        spend: spendInfo ?? null,
        recipient: recipient ? scrub(recipient) : null,
        idempotencyKey: idempotencyKey ? scrub(idempotencyKey) : null,
      },
      now,
    );

    const decision: GrokToolCallDecision = {
      choiceIndex: item.choiceIndex,
      toolCallId: scrub(toolCallId),
      toolName: scrub(toolName),
      verdict: callVerdict,
      reasons: callReasons,
      argsHash,
      audit: { seq: entry.seq, hash: entry.hash },
    };
    if (parsedArgs && !secretBlocked) decision.args = parsedArgs;
    if (spendInfo) decision.spend = spendInfo;
    if (recipient && !secretBlocked) decision.recipient = recipient;
    if (idempotencyKey && !secretBlocked) decision.idempotencyKey = idempotencyKey;
    decisions.push(decision);

    if (callVerdict === "Allow") {
      const commit: PendingCommit = { toolCallId };
      if (idempotencyKey) commit.scopedIdempotencyKey = `${sessionId}:${toolName}:${idempotencyKey}`;
      if (spendInfo && spendBigInt !== undefined && spendBigInt > 0n) {
        const record: GrokSpendRecord = {
          ts: now,
          sessionId,
          asset: spendInfo.asset,
          amount: spendBigInt,
          toolCallId,
          toolName,
        };
        if (idempotencyKey) record.idempotencyKey = idempotencyKey;
        commit.spend = record;
      }
      pendingCommits.push({ decision, commit });
    }
  }

  const anyDeny = decisions.some((d) => d.verdict === "Deny");
  const anyHold = decisions.some((d) => d.verdict === "HoldForHuman");
  const batchVerdict: GrokVerdict = anyDeny ? "Deny" : anyHold ? "HoldForHuman" : "Allow";
  const topReasons = decisions.flatMap((d) => d.reasons);

  let committed = false;
  if (!dryRun) {
    const shouldCommitAll = policy.atomicBatch ? batchVerdict === "Allow" : pendingCommits.length > 0;
    if (shouldCommitAll && pendingCommits.length > 0) {
      for (const { commit } of pendingCommits) {
        if (policy.deduplicateToolCallIds) state.consumeToolCallId(commit.toolCallId, now);
        if (commit.scopedIdempotencyKey) state.consumeIdempotencyKey(commit.scopedIdempotencyKey, now);
        if (commit.spend) state.recordSpend(commit.spend);
      }
      let maxWindow = DAY_MS;
      for (const cap of policy.caps.values()) {
        if (cap.windowMs > maxWindow) maxWindow = cap.windowMs;
      }
      state.prune(now, maxWindow);
      committed = true;
    }
  }

  return finalize(batchVerdict, committed, topReasons, decisions, responseId, model, policy.atomicBatch);
}

/** Stateful wrapper holding policy, rolling-window state, and audit log across turns. */
export class GrokToolGuard {
  readonly policy: GrokToolPolicy;
  readonly state: GrokGuardState;
  readonly audit: AuditLog;
  private readonly clock: () => number;
  private readonly knownSecrets: readonly string[];

  constructor(opts: {
    policy: GrokToolPolicy;
    state?: GrokGuardState;
    audit?: AuditLog;
    clock?: () => number;
    knownSecrets?: readonly string[];
  }) {
    this.policy = opts.policy;
    this.state = opts.state ?? new GrokGuardState();
    this.audit = opts.audit ?? new AuditLog();
    this.clock = opts.clock ?? Date.now;
    this.knownSecrets = opts.knownSecrets ?? [];
  }

  guard(
    response: unknown,
    opts: { sessionId?: string; dryRun?: boolean; knownSecrets?: readonly string[] } = {},
  ): GrokGuardResult {
    const guardOpts: GrokGuardOptions = {
      state: this.state,
      audit: this.audit,
      clock: this.clock,
      knownSecrets: [...this.knownSecrets, ...(opts.knownSecrets ?? [])],
    };
    if (opts.sessionId !== undefined) guardOpts.sessionId = opts.sessionId;
    if (opts.dryRun !== undefined) guardOpts.dryRun = opts.dryRun;
    return guardGrokToolCalls(response, this.policy, guardOpts);
  }

  /** Remaining rolling-window headroom per configured asset. */
  remaining(now: number = this.clock()): Record<string, { perCall: string; window: string; daily?: string }> {
    const out: Record<string, { perCall: string; window: string; daily?: string }> = {};
    for (const [asset, cap] of this.policy.caps) {
      const used = this.state.usage(asset, now, cap.windowMs);
      const entry: { perCall: string; window: string; daily?: string } = {
        perCall: cap.perCall.toString(),
        window: (cap.window > used.window ? cap.window - used.window : 0n).toString(),
      };
      if (cap.daily !== undefined) {
        entry.daily = (cap.daily > used.daily ? cap.daily - used.daily : 0n).toString();
      }
      out[asset] = entry;
    }
    return out;
  }
}
