import { describe, expect, it } from "vitest";
import { PassThrough } from "node:stream";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SystemProgram } from "@solana/web3.js";
import { AuditLog, verifyChain, type AuditEntry } from "../src/audit.js";
import { OpenGuardMcpServer, TOOLS } from "../src/mcp/server.js";
import { parsePolicy, PolicyError } from "../src/policy.js";
import { main } from "../src/cli/main.js";
import { AGENT, ALICE, BASE_POLICY, MALLORY, firewall, legacyTx } from "./helpers.js";

const b64 = (lamports: number, to = ALICE) => Buffer.from(legacyTx([SystemProgram.transfer({ fromPubkey: AGENT, toPubkey: to, lamports })])).toString("base64");

describe("hash-chained audit log", () => {
  const build = () => {
    const log = new AuditLog();
    for (let i = 0; i < 5; i++) log.append({ type: "test", i }, 1000 + i);
    return log.all().map((e) => ({ ...e })) as AuditEntry[];
  };

  it("verifies an untouched chain", () => {
    const check = verifyChain(build());
    expect(check.ok).toBe(true);
  });

  it("detects an edited event", () => {
    const entries = build();
    entries[2] = { ...entries[2]!, event: { type: "test", i: 99 } };
    expect(verifyChain(entries)).toMatchObject({ ok: false, brokenAt: 2 });
  });

  it("detects a deleted entry and a reordering", () => {
    const entries = build();
    expect(verifyChain([...entries.slice(0, 2), ...entries.slice(3)])).toMatchObject({ ok: false, brokenAt: 2 });
    expect(verifyChain([entries[1]!, entries[0]!, ...entries.slice(2)])).toMatchObject({ ok: false, brokenAt: 0 });
  });

  it("detects a recomputed hash that no longer links to the next entry", () => {
    const entries = build();
    const forged = { ...entries[1]!, event: { type: "forged" } };
    const { hash: _h, ...rest } = forged;
    void _h;
    entries[1] = { ...rest, hash: "f".repeat(64) };
    expect(verifyChain(entries).ok).toBe(false);
  });

  it("refuses to load a tampered log file", () => {
    const dir = mkdtempSync(join(tmpdir(), "openguard-audit-"));
    try {
      const file = join(dir, "audit.jsonl");
      const log = new AuditLog(file);
      log.append({ type: "a" });
      log.append({ type: "b" });
      expect(new AuditLog(file).all()).toHaveLength(2);
      writeFileSync(file, readFileSync(file, "utf8").replace('"type":"a"', '"type":"z"'));
      expect(() => new AuditLog(file)).toThrow(/corrupt/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("records every firewall decision, including rejects", async () => {
    const fw = firewall();
    await fw.evaluate({ tx: b64(1), sessionId: "s" });
    await fw.evaluate({ tx: "AAAA", sessionId: "s" });
    const events = fw.audit.all().map((e) => e.event.verdict);
    expect(events).toEqual(["AutoApprove", "Reject"]);
    expect(fw.audit.verify().ok).toBe(true);
  });
});

describe("MCP stdio server", () => {
  const call = async (srv: OpenGuardMcpServer, name: string, args: Record<string, unknown>) => {
    const res = (await srv.handle({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } })) as {
      result: { content: { text: string }[]; isError: boolean };
    };
    return { isError: res.result.isError, body: JSON.parse(res.result.content[0]!.text) as Record<string, unknown> };
  };

  it("exposes exactly the six proposal tools and no hold-approval tool", async () => {
    const srv = new OpenGuardMcpServer(firewall());
    const res = (await srv.handle({ jsonrpc: "2.0", id: 1, method: "tools/list" })) as { result: { tools: { name: string }[] } };
    expect(res.result.tools.map((t) => t.name)).toEqual([
      "openguard_quote_policy",
      "openguard_verify_intent",
      "openguard_simulate_tx",
      "openguard_execute_spl",
      "openguard_revoke_session",
      "openguard_audit_receipt",
    ]);
    expect(TOOLS.some((t) => /approve/i.test(t.name))).toBe(false);
  });

  it("simulate_tx is a dry run and execute_spl records spend", async () => {
    const fw = firewall();
    const srv = new OpenGuardMcpServer(fw);
    const sim = await call(srv, "openguard_simulate_tx", { tx: b64(100_000_000), sessionId: "s" });
    expect(sim.body).toMatchObject({ verdict: "AutoApprove", dryRun: true });
    expect(fw.remaining().SOL!.hourly).toBe("2000000000");
    const exec = await call(srv, "openguard_execute_spl", { tx: b64(100_000_000), sessionId: "s" });
    expect(exec.body).toMatchObject({ verdict: "AutoApprove", dryRun: false });
    expect(fw.remaining().SOL!.hourly).toBe("1900000000");
  });

  it("revoke_session blocks the session and audit_receipt proves it", async () => {
    const fw = firewall();
    const srv = new OpenGuardMcpServer(fw);
    await call(srv, "openguard_revoke_session", { sessionId: "s", reason: "prompt injection suspected" });
    const exec = await call(srv, "openguard_execute_spl", { tx: b64(1, MALLORY), sessionId: "s" });
    expect(exec.body.verdict).toBe("Reject");
    const receipt = await call(srv, "openguard_audit_receipt", {});
    expect(receipt.body).toMatchObject({ chain: { ok: true, length: 2 } });
  });

  it("quote_policy reports caps as strings and verify_intent reports failures without throwing", async () => {
    const srv = new OpenGuardMcpServer(firewall());
    const quote = await call(srv, "openguard_quote_policy", {});
    expect((quote.body.remaining as Record<string, { daily: string }>).SOL!.daily).toBe("5000000000");
    const v = await call(srv, "openguard_verify_intent", { intent: { signer: "x", signature: "y", intent: {} }, sessionId: "s" });
    expect(v.body).toMatchObject({ valid: false, code: "INTENT_SCHEMA" });
  });

  it("returns JSON-RPC errors for unknown methods and tools", async () => {
    const srv = new OpenGuardMcpServer(firewall());
    expect(await srv.handle({ jsonrpc: "2.0", id: 7, method: "nope" })).toMatchObject({ error: { code: -32601 } });
    expect(await srv.handle({ jsonrpc: "2.0", id: 8, method: "tools/call", params: { name: "sign_anything" } })).toMatchObject({ error: { code: -32602 } });
    expect(await srv.handle({ jsonrpc: "2.0", method: "notifications/initialized" })).toBeUndefined();
  });

  it("serves newline-delimited JSON-RPC over streams", async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const chunks: string[] = [];
    output.on("data", (c: Buffer) => chunks.push(c.toString()));
    const done = new OpenGuardMcpServer(firewall()).serve(input, output);
    input.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) + "\n");
    input.write("{not json}\n");
    input.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "openguard_execute_spl", arguments: { tx: "AAAA", sessionId: "s" } } }) + "\n");
    input.end();
    await done;
    const lines = chunks.join("").trim().split("\n").map((l) => JSON.parse(l) as Record<string, unknown>);
    expect(lines).toHaveLength(3);
    expect(lines[0]).toMatchObject({ id: 1, result: { serverInfo: { name: "openguard-solana" } } });
    expect(lines[1]).toMatchObject({ error: { code: -32700 } });
    expect((lines[2]!.result as { content: { text: string }[] }).content[0]!.text).toContain("MALFORMED_TX");
  });
});

describe("policy validation", () => {
  it("rejects float and number amounts", () => {
    expect(() => parsePolicy({ ...BASE_POLICY, caps: { SOL: { perTx: 1.5, hourly: "2", daily: "3" } } })).toThrow(PolicyError);
    expect(() => parsePolicy({ ...BASE_POLICY, caps: { SOL: { perTx: "1e9", hourly: "2", daily: "3" } } })).toThrow(PolicyError);
  });

  it("rejects unknown fields so typos fail loudly", () => {
    expect(() => parsePolicy({ ...BASE_POLICY, recipientAlowlist: [] })).toThrow(/unknown policy field/);
  });

  it("rejects inconsistent cap ordering", () => {
    expect(() => parsePolicy({ ...BASE_POLICY, caps: { SOL: { perTx: "10", hourly: "5", daily: "20" } } })).toThrow(/perTx <= hourly <= daily/);
  });

  it("rejects requireIntent without signers and extraPrograms that shadow core programs", () => {
    expect(() => parsePolicy({ ...BASE_POLICY, requireIntent: true })).toThrow(/intentSigners/);
    expect(() => parsePolicy({ ...BASE_POLICY, extraPrograms: [{ programId: "11111111111111111111111111111111" }] })).toThrow(/core program/);
  });
});

describe("CLI", () => {
  it("check returns exit code 0 / 3 / 1 for approve / hold / reject and audit verify passes", async () => {
    const dir = mkdtempSync(join(tmpdir(), "openguard-cli-"));
    const log = console.log;
    const out: string[] = [];
    console.log = (s: string) => out.push(s);
    try {
      const policyFile = join(dir, "policy.json");
      writeFileSync(policyFile, JSON.stringify(BASE_POLICY));
      const state = join(dir, "state");
      const run = (tx: string) => main(["check", "--policy", policyFile, "--state", state, "--session", "cli", "--tx", tx]);
      expect(await run(b64(1000))).toBe(0);
      expect(await run(b64(800_000_000))).toBe(3);
      expect(await run(b64(50_000_000_000, MALLORY))).toBe(1);
      expect(await main(["hold", "list", "--policy", policyFile, "--state", state])).toBe(0);
      const holds = JSON.parse(out.at(-1)!) as { id: string }[];
      expect(holds).toHaveLength(1);
      expect(await main(["hold", "approve", holds[0]!.id, "--policy", policyFile, "--state", state, "--approver", "joey"])).toBe(0);
      expect(await main(["audit", "verify", "--state", state])).toBe(0);
      expect(JSON.parse(out.at(-1)!)).toMatchObject({ ok: true, length: 4 });
      expect(await main(["decode", "--tx", b64(5)])).toBe(0);
      expect(await main(["--help"])).toBe(0);
      expect(await run(b64(700_000_000))).toBe(3);
      const { holdId } = JSON.parse(out.at(-1)!) as { holdId: string };
      const reject = ["hold", "reject", holdId, "--policy", policyFile, "--state", state];
      expect(await main(reject)).toBe(0);
      expect(await main(reject)).toBe(1);
      expect(JSON.parse(out.at(-1)!)).toMatchObject({ reasons: [{ code: "HOLD_NOT_PENDING" }] });
    } finally {
      console.log = log;
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
