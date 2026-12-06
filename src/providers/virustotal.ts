// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

import { checkStatus } from "../http.js";
import type { Provider, Signal } from "../types.js";
import { arr, num, obj, prune, str, strs } from "./util.js";

export const virustotal: Provider = {
  id: "virustotal",
  name: "VirusTotal",
  exposure: "third-party",
  tier: "keyed",
  keyId: "virustotal",
  // Free public API: 4 requests per minute.
  minIntervalMs: 15_000,
  terms: "Free public key allows 4 lookups a minute and 500 a day; not for commercial use. IP report lookups do not trigger a scan. Passive DNS costs one extra request.",
  homepage: "https://www.virustotal.com/",
  supports: () => true,
  async lookup(ip, ctx) {
    const key = (await ctx.getKey("virustotal")) ?? "";
    const base = `https://www.virustotal.com/api/v3/ip_addresses/${ip.ip}`;
    const r = await ctx.fetchJson(base, { headers: { "x-apikey": key } });
    checkStatus(r, "VirusTotal");
    if (r.status === 404) return { found: false, facts: {}, signals: [] };
    const a = obj(obj(obj(r.body).data).attributes);
    const stats = obj(a.last_analysis_stats);
    const malicious = num(stats.malicious) ?? 0;
    const suspicious = num(stats.suspicious) ?? 0;
    const total = ["malicious", "suspicious", "harmless", "undetected", "timeout"].reduce((n, k) => n + (num(stats[k]) ?? 0), 0);
    const reputation = num(a.reputation);
    const signals: Signal[] = [
      {
        type: "av_detections",
        value: malicious,
        source: "virustotal",
        detail: `${malicious} malicious, ${suspicious} suspicious of ${total} engines${reputation !== undefined ? `; community reputation ${reputation}` : ""}`,
      },
    ];

    const cert = obj(a.last_https_certificate);
    let domains: string[] = strs(obj(cert.extensions).subject_alternative_name, 10);

    if (ctx.options.includePdns) {
      const res = await ctx.fetchJson(`${base}/resolutions?limit=20`, { headers: { "x-apikey": key } });
      if (res.status === 200) {
        for (const item of arr(obj(res.body).data)) {
          const attr = obj(obj(item).attributes);
          const host = str(attr.host_name);
          const date = num(attr.date);
          if (host) domains.push(date ? `${host} (seen ${new Date(date * 1000).toISOString().slice(0, 10)})` : host);
        }
      }
    }
    domains = [...new Set(domains)].slice(0, 30);

    return {
      found: true,
      facts: prune({
        asn: num(a.asn),
        as_name: str(a.as_owner),
        prefix: str(a.network),
        country: str(a.country),
        registry: str(a.regional_internet_registry),
        tags: strs(a.tags),
        domains,
      }),
      signals,
      raw: prune({ last_analysis_stats: stats, reputation, last_analysis_date: num(a.last_analysis_date), cert_subject: str(obj(cert.subject).CN) }),
    };
  },
};
