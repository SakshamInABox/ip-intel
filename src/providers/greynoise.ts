// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

import { checkStatus } from "../http.js";
import { ProviderError, type Provider, type ProviderContext, type ProviderData, type ParsedIp, type Signal } from "../types.js";
import { arr, obj, prune, str, strs } from "./util.js";

async function community(ip: ParsedIp, ctx: ProviderContext, key?: string): Promise<ProviderData> {
  const r = await ctx.fetchJson(`https://api.greynoise.io/v3/community/${ip.ip}`, {
    headers: key ? { key } : {},
  });
  checkStatus(r, "GreyNoise Community");
  const b = obj(r.body);
  const noise = b.noise === true;
  const riot = b.riot === true;
  if (r.status === 404 || (!noise && !riot)) {
    return {
      found: false,
      facts: {},
      signals: [{ type: "mass_scanner", value: false, source: "greynoise", detail: "not observed scanning in the last 90 days" }],
    };
  }
  const signals: Signal[] = [];
  if (noise) signals.push({ type: "mass_scanner", value: true, source: "greynoise", detail: str(b.classification) ?? "unknown" });
  if (riot) signals.push({ type: "benign_service", value: true, source: "greynoise", detail: str(b.name) ?? "RIOT" });
  return {
    found: true,
    facts: prune({ last_seen: str(b.last_seen) }),
    signals,
    raw: prune({ api: "community", classification: str(b.classification), name: str(b.name), link: str(b.link) }),
  };
}

async function enterprise(ip: ParsedIp, ctx: ProviderContext, key: string): Promise<ProviderData> {
  const r = await ctx.fetchJson(`https://api.greynoise.io/v3/ip/${ip.ip}`, { headers: { key } });
  checkStatus(r, "GreyNoise");
  const b = obj(r.body);
  const isi = obj(b.internet_scanner_intelligence);
  const bsi = obj(b.business_service_intelligence);
  const meta = obj(isi.metadata);
  const signals: Signal[] = [];
  const tags = arr(isi.tags).map((t) => str(obj(t).name) ?? str(t)).filter((t): t is string => !!t);
  if (isi.found === true) {
    signals.push({ type: "mass_scanner", value: true, source: "greynoise", detail: [str(isi.classification), str(isi.actor)].filter(Boolean).join(", ") || undefined });
  } else {
    signals.push({ type: "mass_scanner", value: false, source: "greynoise", detail: "not observed scanning" });
  }
  if (isi.tor === true) signals.push({ type: "tor_exit", value: true, source: "greynoise" });
  if (isi.vpn === true) signals.push({ type: "vpn", value: true, source: "greynoise", detail: str(isi.vpn_service) });
  if (bsi.found === true) signals.push({ type: "benign_service", value: true, source: "greynoise", detail: [str(bsi.name), str(bsi.trust_level) && `trust ${str(bsi.trust_level)}`].filter(Boolean).join(", ") });
  return {
    found: isi.found === true || bsi.found === true,
    facts: prune({
      first_seen: str(isi.first_seen),
      last_seen: str(isi.last_seen),
      tags,
      hostnames: str(meta.rdns) ? [str(meta.rdns)!] : undefined,
      country: str(meta.source_country_code),
      org: str(meta.organization),
      vulns: strs(isi.cves, 50),
    }),
    signals,
    raw: prune({ api: "v3/ip", classification: str(isi.classification), actor: str(isi.actor), spoofable: isi.spoofable, category: str(meta.category), bsi_category: str(bsi.category) }),
  };
}

export const greynoise: Provider = {
  id: "greynoise",
  name: "GreyNoise",
  exposure: "third-party",
  tier: "free-with-key",
  keyId: "greynoise",
  minIntervalMs: 1000,
  terms: "Community API works without a key but is capped at a handful of lookups per day (about 10 unauthenticated). A paid key unlocks the full v3 IP lookup. IPv4 only.",
  homepage: "https://www.greynoise.io/",
  // GreyNoise observes IPv4 scanning; the community endpoint rejects IPv6.
  supports: (ip) => ip.version === 4,
  async lookup(ip, ctx) {
    const key = await ctx.getKey("greynoise");
    if (!key) return community(ip, ctx);
    try {
      return await enterprise(ip, ctx, key);
    } catch (e) {
      // Free accounts are not entitled to /v3/ip; fall back to the community endpoint with the key.
      if (e instanceof ProviderError && e.kind === "auth") return community(ip, ctx, key);
      throw e;
    }
  },
};
