// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadSettings } from "../src/config.js";
import { Engine } from "../src/lookup.js";
import type { Provider } from "../src/types.js";

const SECRET = "fake-test-key-not-real-0123456789";

function engineWith(env: Record<string, string>, providers: Provider[], calls: string[] = []) {
  const dir = mkdtempSync(join(tmpdir(), "ipi-"));
  const { settings, keys } = loadSettings({ IP_INTEL_DATA_DIR: dir, IP_INTEL_CONFIG: join(dir, "none.json"), ...env });
  const fetcher = async (url: string) => {
    calls.push(url);
    return { status: 200, body: {} };
  };
  return new Engine(settings, keys, providers, fetcher);
}

const fake = (over: Partial<Provider>): Provider => ({
  id: "fake",
  name: "Fake",
  exposure: "third-party",
  tier: "free",
  minIntervalMs: 0,
  terms: "",
  homepage: "",
  supports: () => true,
  lookup: async () => ({ found: true, facts: { asn: 1, country: "AU" }, signals: [] }),
  ...over,
});

test("private addresses never reach a provider", async () => {
  let called = false;
  const e = engineWith({}, [fake({ lookup: async () => ((called = true), { found: true, facts: {}, signals: [] }) })]);
  const r = await e.lookup("10.0.0.5");
  assert.equal(r.assessed, false);
  assert.equal(r.scope, "special-purpose");
  assert.equal(called, false);
});

test("local lookups only runs local sources only, and settings cannot be loosened per call", async () => {
  const ran: string[] = [];
  const mk = (id: string, exposure: Provider["exposure"]) =>
    fake({ id, exposure, lookup: async () => (ran.push(id), { found: true, facts: {}, signals: [] }) });
  const providers = [mk("loc", "local"), mk("third", "third-party"), mk("active", "owner-visible")];

  const e1 = engineWith({}, providers);
  await e1.lookup("8.8.8.8", { localOnly: true });
  assert.deepEqual(ran, ["loc"]);

  ran.length = 0;
  const e2 = engineWith({ CLAUDE_PLUGIN_OPTION_LOCAL_LOOKUPS_ONLY: "true" }, providers);
  const r = await e2.lookup("8.8.8.8", { localOnly: false });
  assert.deepEqual(ran, ["loc"]);
  assert.deepEqual(r.disclosed_to, []);
});

test("owner-visible sources need allow_live_reverse_dns", async () => {
  const ran: string[] = [];
  const active = fake({ id: "ptr", exposure: "owner-visible", lookup: async () => (ran.push("ptr"), { found: true, facts: {}, signals: [] }) });
  await engineWith({}, [active]).lookup("8.8.8.8");
  assert.deepEqual(ran, []);
  const r = await engineWith({ CLAUDE_PLUGIN_OPTION_ALLOW_LIVE_REVERSE_DNS: "true" }, [active]).lookup("8.8.8.8");
  assert.deepEqual(ran, ["ptr"]);
  assert.ok((r.notices as string[]).some((n) => n.includes("owner could see")));
});

test("keyed providers without a key are listed, not run; unsubstituted placeholders count as unset", async () => {
  const keyed = fake({ id: "spur", tier: "keyed", keyId: "spur" });
  const r = await engineWith({ CLAUDE_PLUGIN_OPTION_SPUR_KEY: "${user_config.spur_key}" }, [keyed]).lookup("8.8.8.8");
  assert.deepEqual(r.not_configured, ["spur"]);
});

test("keys are redacted from errors, including URLs", async () => {
  const leaky = fake({
    id: "abuseipdb",
    tier: "keyed",
    keyId: "abuseipdb",
    lookup: async (_ip, ctx) => {
      const k = await ctx.getKey("abuseipdb");
      throw new Error(`boom ${k} https://x.test/?key=${k}&a=1`);
    },
  });
  const r = await engineWith({ CLAUDE_PLUGIN_OPTION_ABUSEIPDB_KEY: SECRET }, [leaky]).lookup("8.8.8.8");
  const text = JSON.stringify(r);
  assert.ok(!text.includes(SECRET), "secret leaked into output");
  assert.ok(text.includes("[REDACTED]"));
});

test("conflicting country and boolean signals are surfaced", async () => {
  const a = fake({ id: "a", lookup: async () => ({ found: true, facts: { country: "NL" }, signals: [{ type: "vpn", value: true, source: "a" }] }) });
  const b = fake({ id: "b", lookup: async () => ({ found: true, facts: { country: "US" }, signals: [{ type: "vpn", value: false, source: "b" }] }) });
  const r = await engineWith({}, [a, b]).lookup("8.8.8.8");
  const conflicts = r.conflicts as Array<{ field: string }>;
  assert.ok(conflicts.some((c) => c.field === "country"));
  assert.ok(conflicts.some((c) => c.field === "vpn"));
});

test("empty results are flagged as missing evidence", async () => {
  const none = fake({ lookup: async () => ({ found: false, facts: {}, signals: [] }) });
  const r = await engineWith({}, [none]).lookup("8.8.8.8");
  assert.ok((r.notices as string[]).some((n) => n.includes("missing evidence")));
});

test("bulk dedupes, skips private and reports invalid", async () => {
  let n = 0;
  const counter = fake({ lookup: async () => (n++, { found: true, facts: {}, signals: [] }) });
  const r = await engineWith({}, [counter]).bulk(["8.8.8.8", "8.8.8[.]8", "192.168.1.1", "nope", "1.1.1.1"]);
  assert.equal(r.assessed_count, 2);
  assert.equal(n, 2);
  assert.equal((r.special_purpose_skipped as unknown[]).length, 1);
  assert.equal((r.invalid as unknown[]).length, 1);
});

test("rate limited providers are paused", async () => {
  const { ProviderError } = await import("../src/types.js");
  let calls = 0;
  const limited = fake({ id: "gn", lookup: async () => { calls++; throw new ProviderError("GreyNoise rate limit reached.", "rate_limited", 60); } });
  const e = engineWith({}, [limited]);
  const r1 = await e.lookup("8.8.8.8");
  const r2 = await e.lookup("1.1.1.1");
  assert.match(String((r1.sources as Record<string, string>).gn), /^rate_limited/);
  assert.match(String((r2.sources as Record<string, string>).gn), /rate limited until/);
  assert.equal(calls, 1);
});
