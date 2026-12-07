// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

import type { KeyStore, Settings } from "./config.js";
import { fetchJson as defaultFetchJson } from "./http.js";
import { parseIpInput, specialPurpose } from "./ip.js";
import { ListCache } from "./lists.js";
import { PROVIDERS } from "./providers/index.js";
import { prune } from "./providers/util.js";
import {
  ProviderError,
  type Exposure,
  type Facts,
  type FetchInit,
  type HttpResult,
  type ParsedIp,
  type Provider,
  type ProviderData,
  type Signal,
} from "./types.js";

export interface LookupRequest {
  sources?: string[];
  /** Per-call local lookups only. Can only tighten the setting, never loosen it. */
  localOnly?: boolean;
  includePdns?: boolean;
  detail?: "compact" | "full";
}

type SourceStatus =
  | { status: "ok"; data: ProviderData; cached: boolean }
  | { status: "no data"; data: ProviderData; cached: boolean }
  | { status: "skipped"; reason: string }
  | { status: "error"; reason: string }
  | { status: "rate_limited"; reason: string };

/** Earlier sources win for single-valued facts. List facts are merged from everyone. */
const FACT_PRIORITY: Record<string, string[]> = {
  asn: ["cymru", "ipinfo", "spur", "virustotal", "shodan"],
  as_name: ["cymru", "ipinfo", "spur", "virustotal"],
  prefix: ["cymru", "ipinfo", "virustotal"],
  registry: ["cymru", "virustotal"],
  country: ["ipinfo", "spur", "abuseipdb", "shodan", "virustotal", "greynoise", "rdap"],
  city: ["ipinfo", "spur", "shodan"],
  region: ["ipinfo", "spur"],
  network_name: ["rdap"],
  network_range: ["rdap"],
  org: ["rdap", "spur", "shodan", "greynoise"],
  isp: ["abuseipdb", "shodan"],
  usage_type: ["abuseipdb", "spur", "ipinfo"],
  abuse_email: ["rdap", "ipinfo"],
};
const LIST_FACTS = ["hostnames", "domains", "open_ports", "vulns", "tags"] as const;
const LIST_CAP: Record<string, number> = { hostnames: 15, domains: 25, open_ports: 50, vulns: 30, tags: 20 };

const EXPOSURE_NOTE: Record<Exposure, string> = {
  local: "Answered from lists on disk; nobody learns which IP you asked about.",
  "third-party": "The provider learns this IP was looked up, and by which account or source IP. The IP itself is not contacted.",
  "owner-visible": "Sends a query that can reach infrastructure the IP's owner runs, so they could see that someone looked the IP up.",
};

export class Engine {
  readonly lists: ListCache;
  private cache = new Map<string, { at: number; data: ProviderData }>();
  private nextSlot = new Map<string, number>();
  private cooldown = new Map<string, { until: number; reason: string }>();
  private fetcher: (url: string, init: FetchInit, timeoutMs: number) => Promise<HttpResult>;

  constructor(
    readonly settings: Settings,
    readonly keys: KeyStore,
    readonly providers: Provider[] = PROVIDERS,
    fetcher?: (url: string, init: FetchInit, timeoutMs: number) => Promise<HttpResult>,
    lists?: ListCache,
  ) {
    this.fetcher = fetcher ?? defaultFetchJson;
    this.lists = lists ?? new ListCache(settings.dataDir, settings.timeoutMs);
  }

  /** Decide whether a provider runs for this IP, and why not if it doesn't. */
  private gate(p: Provider, ip: ParsedIp, localOnly: boolean): string | undefined {
    if (!p.supports(ip)) return `does not support IPv${ip.version}`;
    if (this.settings.disabledSources.has(p.id)) return "disabled in settings";
    if (localOnly && p.exposure !== "local") return "local lookups only";
    if (p.exposure === "owner-visible" && !this.settings.allowLiveReverseDns) return "live reverse DNS can be seen by the IP's owner; off unless \"Allow live reverse DNS lookups\" is on in settings";
    if (p.tier === "keyed" && p.keyId && !this.keys.has(p.keyId)) return "no API key";
    const cd = this.cooldown.get(p.id);
    if (cd && cd.until > Date.now()) return `rate limited until ${new Date(cd.until).toISOString()}`;
    return undefined;
  }

  private async pace(p: Provider, deadline: number): Promise<boolean> {
    if (!p.minIntervalMs) return true;
    const now = Date.now();
    const slot = Math.max(now, this.nextSlot.get(p.id) ?? 0);
    if (slot > deadline) return false;
    this.nextSlot.set(p.id, slot + p.minIntervalMs);
    if (slot > now) await new Promise((r) => setTimeout(r, slot - now));
    return true;
  }

  private async runProvider(p: Provider, ip: ParsedIp, req: LookupRequest, deadline: number): Promise<SourceStatus> {
    const pdns = !!req.includePdns && p.id === "virustotal";
    const cacheKey = `${p.id}|${ip.ip}|${pdns}`;
    const hit = this.cache.get(cacheKey);
    if (hit && Date.now() - hit.at < this.settings.cacheTtlMs) {
      return { status: hit.data.found ? "ok" : "no data", data: hit.data, cached: true };
    }

    if (p.tier === "keyed" && p.keyId) {
      const key = await this.keys.get(p.keyId);
      // Reported as skipped: the provider was never contacted, so nothing was disclosed.
      if (!key) return { status: "skipped", reason: `API key could not be loaded: ${this.keys.error(p.keyId) ?? "unknown error"}` };
    }

    if (!(await this.pace(p, deadline))) {
      return { status: "skipped", reason: "deferred to respect the provider's free-tier rate limit; ask again shortly or narrow sources" };
    }

    try {
      const data = await p.lookup(ip, {
        getKey: (id) => this.keys.get(id),
        fetchJson: (url, init = {}) => this.fetcher(url, init, this.settings.timeoutMs),
        lists: this.lists,
        options: { includePdns: pdns },
      });
      this.cache.set(cacheKey, { at: Date.now(), data });
      return { status: data.found ? "ok" : "no data", data, cached: false };
    } catch (e) {
      const msg = this.keys.redact(e instanceof Error ? e.message : String(e));
      if (e instanceof ProviderError && e.kind === "rate_limited") {
        const until = Date.now() + (e.retryAfterSec ? e.retryAfterSec * 1000 : 15 * 60_000);
        this.cooldown.set(p.id, { until, reason: msg });
        return { status: "rate_limited", reason: `${msg} Paused until ${new Date(until).toISOString()}.` };
      }
      return { status: "error", reason: msg };
    }
  }

  async lookup(input: string, req: LookupRequest = {}, budgetMs = 90_000): Promise<Record<string, unknown>> {
    const parsed = parseIpInput(input);
    if (!parsed.ok) return { input, assessed: false, error: parsed.error };
    const ip = parsed.ip;
    const special = specialPurpose(ip);
    if (special) {
      return {
        ip: ip.ip,
        version: ip.version,
        scope: "special-purpose",
        range: special.cidr,
        category: special.label,
        assessed: false,
        message: "ip-intel does not assess private, reserved or other special-purpose addresses. Nothing was sent to any provider.",
      };
    }

    const localOnly = this.settings.localOnly || req.localOnly === true;
    const requested = req.sources?.map((s) => s.toLowerCase());
    const unknown = requested?.filter((s) => !this.providers.some((p) => p.id === s)) ?? [];
    const deadline = Date.now() + budgetMs;

    const statuses = new Map<string, SourceStatus>();
    const notConfigured: string[] = [];
    await Promise.all(
      this.providers.map(async (p) => {
        if (requested && !requested.includes(p.id)) return;
        const reason = this.gate(p, ip, localOnly);
        if (reason === "no API key") {
          notConfigured.push(p.id);
          return;
        }
        if (reason) {
          statuses.set(p.id, { status: "skipped", reason });
          return;
        }
        statuses.set(p.id, await this.runProvider(p, ip, req, deadline));
      }),
    );

    return this.assemble(ip, statuses, notConfigured, unknown, localOnly, req.detail ?? "compact");
  }

  private assemble(
    ip: ParsedIp,
    statuses: Map<string, SourceStatus>,
    notConfigured: string[],
    unknown: string[],
    localOnly: boolean,
    detail: "compact" | "full",
  ): Record<string, unknown> {
    const order = this.providers.map((p) => p.id).filter((id) => statuses.has(id));
    const data = new Map<string, ProviderData>();
    for (const id of order) {
      const s = statuses.get(id)!;
      if (s.status === "ok" || s.status === "no data") data.set(id, s.data);
    }

    // Single-valued facts by priority, plus conflict detection on the ones that matter.
    const summary: Facts = {};
    const conflicts: Array<Record<string, unknown>> = [];
    for (const [field, prio] of Object.entries(FACT_PRIORITY)) {
      const values = new Map<string, string[]>();
      const ranked = [...prio, ...order.filter((id) => !prio.includes(id))];
      for (const id of ranked) {
        const v = data.get(id)?.facts[field as keyof Facts];
        if (v === undefined || Array.isArray(v)) continue;
        const key = String(v);
        if (!values.has(key)) values.set(key, []);
        values.get(key)!.push(id);
        if (summary[field as keyof Facts] === undefined) (summary as Record<string, unknown>)[field] = v;
      }
      if ((field === "asn" || field === "country") && values.size > 1) {
        conflicts.push({
          field,
          values: Object.fromEntries(values),
          note:
            field === "country"
              ? "Registry country, geolocation and VPN egress country can all legitimately differ."
              : "Sources disagree on the origin ASN; check for recent re-routing, MOAS or stale data.",
        });
      }
    }
    for (const field of LIST_FACTS) {
      const merged: Array<string | number> = [];
      for (const id of order) {
        for (const v of (data.get(id)?.facts[field] as Array<string | number> | undefined) ?? []) {
          if (!merged.includes(v)) merged.push(v);
        }
      }
      if (merged.length) (summary as Record<string, unknown>)[field] = merged.slice(0, LIST_CAP[field]);
    }
    if (summary.open_ports) (summary.open_ports as number[]).sort((a, b) => a - b);

    const signals: Signal[] = [];
    for (const id of order) for (const s of data.get(id)?.signals ?? []) signals.push(prune(s));

    // Boolean signals where sources disagree.
    const byType = new Map<string, { yes: string[]; no: string[] }>();
    for (const s of signals) {
      if (typeof s.value !== "boolean") continue;
      const e = byType.get(s.type) ?? { yes: [], no: [] };
      (s.value ? e.yes : e.no).push(s.source);
      byType.set(s.type, e);
    }
    for (const [type, e] of byType) {
      if (e.yes.length && e.no.length) conflicts.push({ field: type, true: e.yes, false: e.no });
    }

    const queried = order.filter((id) => {
      const s = statuses.get(id)!;
      return s.status !== "skipped" && !(s.status === "ok" || s.status === "no data" ? s.cached : false);
    });
    const exposureOf = (id: string) => this.providers.find((p) => p.id === id)!.exposure;
    const disclosedTo = queried.filter((id) => exposureOf(id) !== "local");
    for (const id of queried) {
      for (const extra of data.get(id)?.alsoDisclosedTo ?? []) if (!disclosedTo.includes(extra)) disclosedTo.push(extra);
    }
    const touched = queried.filter((id) => exposureOf(id) === "owner-visible");

    const sources: Record<string, unknown> = {};
    for (const id of order) {
      const s = statuses.get(id)!;
      if (detail === "full") {
        const d = s.status === "ok" || s.status === "no data" ? s.data : undefined;
        sources[id] = prune({
          status: s.status,
          exposure: exposureOf(id),
          cached: d ? (s as { cached: boolean }).cached : undefined,
          reason: "reason" in s ? s.reason : undefined,
          facts: d && Object.keys(d.facts).length ? d.facts : undefined,
          raw: d?.raw,
        });
      } else {
        sources[id] = "reason" in s ? `${s.status}: ${s.reason}` : s.status;
      }
    }

    const notices: string[] = [];
    if (localOnly) notices.push("Local lookups only: just the lists on this computer were checked (Tor exits, known VPN and datacenter ranges). Ownership, location and reputation were not looked up.");
    if (touched.length) notices.push(`Ran lookups the IP's owner could see (${touched.join(", ")}).`);
    if (unknown.length) notices.push(`Unknown source ids ignored: ${unknown.join(", ")}. Call ip_intel_status for valid ids.`);
    if (![...data.values()].some((d) => d.found)) {
      notices.push("No source returned data. Treat this as missing evidence, not as a clean result.");
    }

    return {
      ...prune({
        ip: ip.ip,
        version: ip.version,
        scope: "public",
        assessed: true,
        headline: headline(summary, signals),
        summary: prune(summary),
        signals,
        conflicts,
        sources,
        not_configured: notConfigured.length ? notConfigured : undefined,
        notices,
      }),
      // Always present, even when empty: "nothing was disclosed" is itself useful.
      disclosed_to: disclosedTo,
    };
  }

  async bulk(inputs: string[], req: LookupRequest = {}): Promise<Record<string, unknown>> {
    const seen = new Map<string, string>();
    const invalid: Array<{ input: string; error: string }> = [];
    const special: Array<{ ip: string; category: string }> = [];
    for (const raw of inputs) {
      const p = parseIpInput(raw);
      if (!p.ok) {
        invalid.push({ input: String(raw).slice(0, 80), error: p.error });
        continue;
      }
      const sp = specialPurpose(p.ip);
      if (sp) {
        if (!special.some((s) => s.ip === p.ip.ip)) special.push({ ip: p.ip.ip, category: sp.label });
        continue;
      }
      if (!seen.has(p.ip.ip)) seen.set(p.ip.ip, raw);
    }

    const ips = [...seen.keys()];
    const results: Array<Record<string, unknown>> = new Array(ips.length);
    const deadline = 280_000;
    const started = Date.now();
    let next = 0;
    const worker = async () => {
      while (next < ips.length) {
        const i = next++;
        const remaining = Math.max(5_000, deadline - (Date.now() - started));
        const r = await this.lookup(ips[i], req, remaining);
        if ((req.detail ?? "compact") === "compact") {
          delete r.disclosed_to;
          delete r.version;
          delete r.scope;
          delete r.assessed;
          const s = r.summary as Facts | undefined;
          if (s?.hostnames) s.hostnames = s.hostnames.slice(0, 5);
          if (s?.domains) s.domains = s.domains.slice(0, 5);
          if (s?.vulns) s.vulns = s.vulns.slice(0, 5);
        }
        results[i] = r;
      }
    };
    await Promise.all(Array.from({ length: Math.min(4, ips.length) }, worker));

    const disclosed = new Set<string>();
    for (const id of this.providers.map((p) => p.id)) {
      if (results.some((r) => {
        const s = (r.sources as Record<string, unknown> | undefined)?.[id];
        const st = typeof s === "string" ? s : (s as { status?: string } | undefined)?.status;
        return st === "ok" || st === "no data" || st?.startsWith("error") || st?.startsWith("rate_limited");
      }) && this.providers.find((p) => p.id === id)!.exposure !== "local") disclosed.add(id);
    }

    return {
      ...prune({
      assessed_count: ips.length,
      results,
      special_purpose_skipped: special.length ? special : undefined,
      invalid: invalid.length ? invalid : undefined,
      note: special.length ? "Special-purpose addresses (private, reserved, documentation, etc.) are not assessed and were not sent anywhere." : undefined,
      }),
      disclosed_to: [...disclosed],
    };
  }

  status(): Record<string, unknown> {
    const s = this.settings;
    return {
      plugin: "ip-intel 0.1.2 by Saksham Anand (https://sakshamanand.com), Apache-2.0",
      local_lookups_only: s.localOnly,
      allow_live_reverse_dns: s.allowLiveReverseDns,
      cache_ttl_minutes: Math.round(s.cacheTtlMs / 60_000),
      config_file: s.configPath,
      warnings: s.configWarnings.length ? s.configWarnings : undefined,
      exposure_levels: EXPOSURE_NOTE,
      providers: this.providers.map((p) => {
        const key = p.keyId ? this.keys.status(p.keyId) : undefined;
        const gate = (() => {
          if (s.disabledSources.has(p.id)) return "disabled in settings";
          if (s.localOnly && p.exposure !== "local") return "off: local lookups only";
          if (p.exposure === "owner-visible" && !s.allowLiveReverseDns) return "off: Allow live reverse DNS lookups is off";
          if (p.tier === "keyed" && !key?.configured) return "off: no API key";
          if (key?.state === "error") return "error: key could not be loaded";
          const cd = this.cooldown.get(p.id);
          if (cd && cd.until > Date.now()) return `paused: rate limited until ${new Date(cd.until).toISOString()}`;
          return "enabled";
        })();
        return prune({
          id: p.id,
          name: p.name,
          state: gate,
          exposure: p.exposure,
          tier: p.tier,
          ipv6: p.supports({ ip: "2001:4860::1", version: 6 }),
          key: key
            ? prune({ configured: key.configured, from: key.origin, kind: key.kind, state: key.state, error: key.error })
            : undefined,
          list: p.exposure === "local" ? this.lists.age(p.id === "x4b-vpn" ? "x4b-vpn" : p.id) : undefined,
          terms: p.terms,
          homepage: p.homepage,
        });
      }),
    };
  }
}

function headline(s: Facts, signals: Signal[]): string {
  const parts: string[] = [];
  if (s.asn || s.as_name) parts.push([s.asn ? `AS${s.asn}` : "", s.as_name ?? ""].join(" ").trim());
  if (s.prefix) parts.push(s.prefix);
  if (s.country) parts.push(s.country);
  const flags: string[] = [];
  const pos = (t: Signal["type"]) => signals.filter((x) => x.type === t && x.value === true);
  const label: Array<[Signal["type"], string]> = [
    ["tor_exit", "Tor exit"],
    ["vpn", "VPN"],
    ["proxy", "proxy"],
    ["residential_proxy", "residential proxy"],
    ["relay", "relay"],
    ["anonymizer", "anonymizer"],
    ["hosting", "hosting"],
    ["mobile", "mobile"],
    ["benign_service", "known benign service"],
  ];
  for (const [t, l] of label) {
    const hits = pos(t);
    if (hits.length) {
      const d = hits.find((h) => h.detail && !h.detail.startsWith("tag:") && !h.detail.startsWith("known"))?.detail;
      flags.push(`${l} (${hits.map((h) => h.source).join("+")}${d ? `: ${d.split(",")[0]}` : ""})`);
    }
  }
  const scan = signals.find((x) => x.type === "mass_scanner" && x.value === true);
  if (scan) flags.push(`scanner (greynoise: ${scan.detail ?? "observed"})`);
  if (flags.length) parts.push(flags.join(", "));
  const abuse = signals.find((x) => x.type === "abuse_reports");
  if (abuse) parts.push(`AbuseIPDB ${abuse.value}%`);
  const av = signals.find((x) => x.type === "av_detections");
  if (av) parts.push(`VT ${av.value} malicious`);
  const vulns = s.vulns?.length;
  if (s.open_ports?.length) parts.push(`ports ${s.open_ports.slice(0, 8).join(",")}${s.open_ports.length > 8 ? ",…" : ""}`);
  if (vulns) parts.push(`${vulns} known CVEs`);
  return parts.join(" | ") || "no data";
}
