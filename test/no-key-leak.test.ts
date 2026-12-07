// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.
//
// Canary test: every keyed provider gets a unique fake key, then each one is pushed through
// every failure mode we can simulate. No key may appear, raw or URL-encoded, in tool output,
// in anything written to stdout/stderr, or in any file under the data directory.
//
// The fake transport is deliberately leaky: it echoes the request URL and headers (which
// carry the key) back in error messages and response bodies, the way a misbehaving HTTP
// layer or a vendor error page might. Redaction has to hold anyway.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { KEY_IDS, loadSettings } from "../src/config.js";
import { fetchJson } from "../src/http.js";
import { Engine } from "../src/lookup.js";
import { PROVIDERS } from "../src/providers/index.js";
import { ProviderError, type FetchInit, type HttpResult } from "../src/types.js";

// Must be a public address: special-purpose ones (including documentation ranges) never reach a provider.
const IP = "8.8.8.8";

// Unique per key id, and long enough that redact() will act on it (it ignores values under 6 chars).
const CANARY: Record<string, string> = Object.fromEntries(
  KEY_IDS.map((id) => [id, `canary-${id}-Zq8xV3mK7pLw2Rt9`]),
);

/** Every form a key could take on the way out. */
function forms(): string[] {
  const out = new Set<string>();
  for (const k of Object.values(CANARY)) {
    out.add(k);
    out.add(encodeURIComponent(k));
    out.add(Buffer.from(k).toString("base64"));
  }
  return [...out];
}

function assertNoCanary(where: string, text: string): void {
  for (const f of forms()) assert.ok(!text.includes(f), `key leaked into ${where}: found ${JSON.stringify(f)}`);
}

function filesUnder(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...filesUnder(p));
    else out.push(p);
  }
  return out;
}

type Fetcher = (url: string, init: FetchInit, timeoutMs: number) => Promise<HttpResult>;

const echo = (url: string, init: FetchInit) => `request ${url} headers ${JSON.stringify(init.headers ?? {})}`;

/** Failure modes, each with a transport that leaks the request back. */
const SCENARIOS: Record<string, Fetcher> = {
  "network error echoing the request": async (url, init) => {
    throw new Error(`fetch failed: ${echo(url, init)}`);
  },
  "provider error echoing the request": async (url, init) => {
    throw new ProviderError(`upstream said: ${echo(url, init)}`, "network");
  },
  "timeout echoing the request": async (url, init) => {
    throw new ProviderError(`timed out: ${echo(url, init)}`, "timeout");
  },
  "rate limited echoing the request": async (url, init) => {
    throw new ProviderError(`slow down: ${echo(url, init)}`, "rate_limited", 30);
  },
  "HTTP 400 with an echoing JSON body": async (url, init) => ({ status: 400, body: { error: echo(url, init) } }),
  "HTTP 401 with an echoing JSON body": async (url, init) => ({ status: 401, body: { message: `invalid key: ${echo(url, init)}` } }),
  "HTTP 403 with an echoing text body": async (url, init) => ({ status: 403, body: `Forbidden. ${echo(url, init)}` }),
  "HTTP 429 with an echoing body": async (url, init) => ({ status: 429, body: { error: echo(url, init) }, retryAfterSec: 30 }),
  "HTTP 500 with an echoing HTML body": async (url, init) => ({ status: 500, body: `<html><pre>${echo(url, init)}</pre></html>` }),
  "HTTP 200 with a malformed body": async () => ({ status: 200, body: "<<not json>>" }),
  "HTTP 200 with an empty object": async () => ({ status: 200, body: {} }),
};

// The real providers, minus rate-limit pacing (VirusTotal waits 15 s between calls).
const TEST_PROVIDERS = PROVIDERS.map((p) => ({ ...p, minIntervalMs: 0 }));
const KEYED_SOURCES = TEST_PROVIDERS.filter((p) => p.keyId).map((p) => p.id);

function setup(fetcher: Fetcher) {
  const dir = mkdtempSync(join(tmpdir(), "ipi-leak-"));
  // Half the keys come from a config file and half from plugin settings, so both paths are covered.
  const fileKeys: Record<string, string> = {};
  const env: Record<string, string> = { IP_INTEL_DATA_DIR: join(dir, "data"), IP_INTEL_CONFIG: join(dir, "config.json") };
  KEY_IDS.forEach((id, i) => {
    if (i % 2) fileKeys[id] = CANARY[id];
    else env[`CLAUDE_PLUGIN_OPTION_${id.toUpperCase()}_KEY`] = CANARY[id];
  });
  writeFileSync(env.IP_INTEL_CONFIG, JSON.stringify({ keys: fileKeys }), { mode: 0o600 });
  const { settings, keys } = loadSettings(env);
  return { dir, engine: new Engine(settings, keys, TEST_PROVIDERS, fetcher) };
}

/** Capture everything written to stdout and stderr while fn runs. */
async function captureOutput<T>(fn: () => Promise<T>): Promise<{ result: T; output: string }> {
  let output = "";
  const out = process.stdout.write.bind(process.stdout);
  const err = process.stderr.write.bind(process.stderr);
  const grab = (chunk: unknown) => ((output += String(chunk)), true);
  process.stdout.write = grab as typeof process.stdout.write;
  process.stderr.write = grab as typeof process.stderr.write;
  try {
    return { result: await fn(), output };
  } finally {
    process.stdout.write = out;
    process.stderr.write = err;
  }
}

test("canary keys cover every keyed provider", () => {
  assert.ok(KEYED_SOURCES.length >= 6, `expected the keyed providers, got ${KEYED_SOURCES.join(",")}`);
  for (const p of TEST_PROVIDERS.filter((p) => p.keyId)) assert.ok(CANARY[p.keyId!], `no canary for ${p.id}`);
});

for (const [name, fetcher] of Object.entries(SCENARIOS)) {
  test(`no key leaks: ${name}`, async () => {
    const { dir, engine } = setup(fetcher);
    const req = { sources: KEYED_SOURCES, includePdns: true };
    const { result, output } = await captureOutput(async () => ({
      compact: await engine.lookup(IP, req),
      full: await engine.lookup(IP, { ...req, detail: "full" }),
      bulk: await engine.bulk([IP], { ...req, detail: "full" }),
      status: engine.status(),
    }));

    assertNoCanary("tool output", JSON.stringify(result));
    assertNoCanary("stdout/stderr", output);
    for (const f of filesUnder(dir).filter((f) => !f.endsWith("config.json"))) {
      assertNoCanary(`file ${f}`, readFileSync(f, "latin1"));
    }

    // Sanity: on the first lookup every keyed provider really ran with its key, so the test
    // isn't passing vacuously. (Later calls may be skipped: a 429 pauses the provider.)
    const sources = (result.compact.sources ?? {}) as Record<string, string>;
    for (const id of KEYED_SOURCES) {
      assert.ok(sources[id] && !sources[id].startsWith("skipped"), `${id} did not run: ${sources[id]}`);
    }
  });
}

test("the real HTTP client keeps keys out of its errors", async () => {
  const key = CANARY.shodan;
  // Port 1 on loopback refuses the connection immediately; nothing leaves the machine.
  await assert.rejects(
    fetchJson(`http://127.0.0.1:1/host?key=${encodeURIComponent(key)}`, { headers: { "x-apikey": key } }, 2000),
    (e: Error) => {
      assertNoCanary("fetchJson error", `${e.message} ${String(e.stack)} ${JSON.stringify(e)}`);
      return true;
    },
  );
});
