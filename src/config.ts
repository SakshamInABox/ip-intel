// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

import { readFileSync, statSync } from "node:fs";
import { homedir, platform } from "node:os";
import { join } from "node:path";
import { resolveSecret, secretKind, SecretError, type SecretKind } from "./secrets.js";
import type { KeyId } from "./types.js";

export const KEY_IDS: KeyId[] = ["abuseipdb", "spur", "virustotal", "greynoise", "shodan", "ipinfo"];

/**
 * Where settings come from, highest precedence first:
 *  1. Plugin settings (Claude Code userConfig / desktop extension settings), passed in as CLAUDE_PLUGIN_OPTION_* env vars
 *     (mapped from ${user_config.*} in plugin.json and the desktop manifest.)
 *  2. Environment variables IP_INTEL_* set where Claude was launched.
 *  3. Config file: $IP_INTEL_CONFIG, else $XDG_CONFIG_HOME/ip-intel/config.json, else ~/.config/ip-intel/config.json.
 */
export interface Settings {
  localOnly: boolean;
  allowLiveReverseDns: boolean;
  disabledSources: Set<string>;
  cacheTtlMs: number;
  timeoutMs: number;
  dataDir: string;
  configPath: string;
  configWarnings: string[];
}

interface FileConfig {
  keys?: Partial<Record<KeyId, string>>;
  local_lookups_only?: boolean;
  allow_live_reverse_dns?: boolean;
  disabled_sources?: string[] | string;
  cache_ttl_minutes?: number;
  timeout_seconds?: number;
}

/** Treat empty strings and unsubstituted ${...} placeholders as unset. */
function clean(v: string | undefined): string | undefined {
  if (v === undefined) return undefined;
  const t = v.trim();
  if (!t || /^\$\{[^}]*\}$/.test(t)) return undefined;
  return t;
}

function bool(v: string | undefined): boolean | undefined {
  const t = clean(v)?.toLowerCase();
  if (t === undefined) return undefined;
  if (["1", "true", "yes", "on"].includes(t)) return true;
  if (["0", "false", "no", "off"].includes(t)) return false;
  return undefined;
}

function list(v: string | string[] | undefined): string[] {
  if (!v) return [];
  const arr = Array.isArray(v) ? v : (clean(v) ?? "").split(/[,\s]+/);
  return arr.map((s) => s.trim().toLowerCase()).filter(Boolean);
}

function configPath(env: NodeJS.ProcessEnv): string {
  const explicit = clean(env.IP_INTEL_CONFIG);
  if (explicit) return explicit;
  const xdg = clean(env.XDG_CONFIG_HOME) ?? join(homedir(), ".config");
  return join(xdg, "ip-intel", "config.json");
}

function readConfigFile(path: string, warnings: string[]): FileConfig {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    return {};
  }
  let parsed: FileConfig;
  try {
    parsed = JSON.parse(text) as FileConfig;
  } catch {
    warnings.push(`Config file ${path} is not valid JSON and was ignored.`);
    return {};
  }
  const literalKeys = Object.values(parsed.keys ?? {}).some((v) => v && secretKind(String(v)) === "literal");
  if (literalKeys && platform() !== "win32") {
    try {
      const mode = statSync(path).mode & 0o077;
      if (mode) warnings.push(`Config file ${path} holds literal API keys and is readable by other users. Run: chmod 600 "${path}"`);
    } catch {
      /* ignore */
    }
  }
  if (literalKeys) {
    warnings.push("Config file holds literal API keys. Prefer op:// or keychain: references, or the plugin settings screen.");
  }
  return parsed;
}

export function loadSettings(env: NodeJS.ProcessEnv = process.env): { settings: Settings; keys: KeyStore } {
  const warnings: string[] = [];
  const path = configPath(env);
  const file = readConfigFile(path, warnings);

  const localOnly =
    bool(env.CLAUDE_PLUGIN_OPTION_LOCAL_LOOKUPS_ONLY) === true ||
    bool(env.IP_INTEL_LOCAL_LOOKUPS_ONLY) === true ||
    file.local_lookups_only === true;

  const allowLiveReverseDns =
    bool(env.CLAUDE_PLUGIN_OPTION_ALLOW_LIVE_REVERSE_DNS) ?? bool(env.IP_INTEL_ALLOW_LIVE_REVERSE_DNS) ?? file.allow_live_reverse_dns ?? false;

  const disabledSources = new Set([
    ...list(env.CLAUDE_PLUGIN_OPTION_DISABLED_SOURCES),
    ...list(env.IP_INTEL_DISABLED_SOURCES),
    ...list(file.disabled_sources),
  ]);

  const ttlMin = Number(clean(env.CLAUDE_PLUGIN_OPTION_CACHE_TTL_MINUTES) ?? clean(env.IP_INTEL_CACHE_TTL_MINUTES) ?? file.cache_ttl_minutes ?? 60);
  const timeoutSec = Number(clean(env.IP_INTEL_TIMEOUT_SECONDS) ?? file.timeout_seconds ?? 10);

  const dataDir =
    clean(env.IP_INTEL_DATA_DIR) ??
    clean(env.CLAUDE_PLUGIN_DATA) ??
    join(clean(env.XDG_CACHE_HOME) ?? join(homedir(), ".cache"), "ip-intel");

  const keySources = new Map<KeyId, { value: string; origin: KeyOrigin }>();
  for (const id of KEY_IDS) {
    const upper = id.toUpperCase();
    const fromSettings = clean(env[`CLAUDE_PLUGIN_OPTION_${upper}_KEY`]);
    const fromEnv = clean(env[`IP_INTEL_${upper}_KEY`]);
    const fromFile = clean(file.keys?.[id] ? String(file.keys[id]) : undefined);
    if (fromSettings) keySources.set(id, { value: fromSettings, origin: "plugin settings" });
    else if (fromEnv) keySources.set(id, { value: fromEnv, origin: "environment" });
    else if (fromFile) keySources.set(id, { value: fromFile, origin: "config file" });
  }

  return {
    settings: {
      localOnly,
      allowLiveReverseDns: allowLiveReverseDns && !localOnly,
      disabledSources,
      cacheTtlMs: Math.max(0, Number.isFinite(ttlMin) ? ttlMin : 60) * 60_000,
      timeoutMs: Math.min(60, Math.max(2, Number.isFinite(timeoutSec) ? timeoutSec : 10)) * 1000,
      dataDir,
      configPath: path,
      configWarnings: warnings,
    },
    keys: new KeyStore(keySources),
  };
}

export type KeyOrigin = "plugin settings" | "environment" | "config file";

export interface KeyStatus {
  configured: boolean;
  origin?: KeyOrigin;
  kind?: SecretKind;
  state: "not configured" | "not yet resolved" | "ready" | "error";
  error?: string;
}

/**
 * Resolves keys lazily, so a 1Password or Keychain prompt only appears the first time a
 * provider that needs it is used. Resolved values live in memory only and are tracked so
 * they can be scrubbed from any error text.
 */
export class KeyStore {
  private resolved = new Map<KeyId, string>();
  private pending = new Map<KeyId, Promise<string | undefined>>();
  private errors = new Map<KeyId, string>();
  private errorAt = new Map<KeyId, number>();
  /** After a failure (e.g. a declined Touch ID prompt), try again on the next lookup after this long. */
  static RETRY_AFTER_MS = 60_000;

  constructor(private sources: Map<KeyId, { value: string; origin: KeyOrigin }>) {}

  has(id: KeyId): boolean {
    return this.sources.has(id);
  }

  async get(id: KeyId): Promise<string | undefined> {
    const cached = this.resolved.get(id);
    if (cached) return cached;
    const src = this.sources.get(id);
    if (!src) return undefined;
    if (this.errors.has(id)) {
      if (Date.now() - (this.errorAt.get(id) ?? 0) < KeyStore.RETRY_AFTER_MS) return undefined;
      this.retry(id);
    }
    let p = this.pending.get(id);
    if (!p) {
      p = resolveSecret(src.value)
        .then((v) => {
          this.resolved.set(id, v);
          return v;
        })
        .catch((e: unknown) => {
          this.errors.set(id, e instanceof SecretError ? e.message : "Could not resolve the key.");
          this.errorAt.set(id, Date.now());
          return undefined;
        })
        .finally(() => this.pending.delete(id));
      this.pending.set(id, p);
    }
    return p;
  }

  error(id: KeyId): string | undefined {
    return this.errors.get(id);
  }

  /** Clear a failed resolution so the next lookup retries (e.g. after unlocking 1Password). */
  retry(id: KeyId): void {
    this.errors.delete(id);
    this.errorAt.delete(id);
  }

  status(id: KeyId): KeyStatus {
    const src = this.sources.get(id);
    if (!src) return { configured: false, state: "not configured" };
    const base = { configured: true, origin: src.origin, kind: secretKind(src.value) };
    if (this.errors.has(id)) return { ...base, state: "error", error: this.errors.get(id) };
    if (this.resolved.has(id)) return { ...base, state: "ready" };
    return { ...base, state: "not yet resolved" };
  }

  /** Remove any resolved key, or literal configured value, from a string. */
  redact(text: string): string {
    let out = text;
    const secrets = new Set<string>([...this.resolved.values()]);
    for (const s of this.sources.values()) if (secretKind(s.value) === "literal") secrets.add(s.value);
    for (const s of secrets) {
      if (s.length >= 6) out = out.split(s).join("[REDACTED]");
    }
    return out.replace(/([?&](?:key|token|apikey|api_key)=)[^&\s"]+/gi, "$1[REDACTED]");
  }
}
