// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

import { checkStatus } from "../http.js";
import type { Provider, Signal, SignalType } from "../types.js";
import { arr, num, obj, prune, str, strs } from "./util.js";

const TUNNEL_SIGNAL: Record<string, SignalType> = {
  VPN: "vpn",
  PROXY: "proxy",
  TOR: "tor_exit",
  RELAY: "relay",
};

export const spur: Provider = {
  id: "spur",
  name: "Spur Context API",
  exposure: "third-party",
  tier: "keyed",
  keyId: "spur",
  minIntervalMs: 100,
  terms: "Paid API token. Strongest source for VPN operator, residential proxy and anonymiser attribution.",
  homepage: "https://spur.us/",
  supports: () => true,
  async lookup(ip, ctx) {
    const key = await ctx.getKey("spur");
    const r = await ctx.fetchJson(`https://api.spur.us/v2/context/${ip.ip}`, { headers: { Token: key ?? "" } });
    checkStatus(r, "Spur");
    if (r.status === 404) return { found: false, facts: {}, signals: [] };
    const b = obj(r.body);
    const as = obj(b.as);
    const loc = obj(b.location);
    const client = obj(b.client);
    const infra = str(b.infrastructure);
    const signals: Signal[] = [];

    const tunnels = arr(b.tunnels).map(obj);
    for (const t of tunnels) {
      const type = str(t.type)?.toUpperCase() ?? "TUNNEL";
      const operator = str(t.operator) ?? str(obj(t.operator).name);
      signals.push({
        type: TUNNEL_SIGNAL[type] ?? "anonymizer",
        value: true,
        source: "spur",
        detail: [operator, t.anonymous === true ? "anonymous" : undefined, type].filter(Boolean).join(", "),
      });
    }
    const proxies = strs(client.proxies);
    if (proxies.length) signals.push({ type: "residential_proxy", value: true, source: "spur", detail: proxies.slice(0, 5).join(", ") });
    if (!tunnels.length && !proxies.length) signals.push({ type: "anonymizer", value: false, source: "spur", detail: "no tunnel or proxy observed" });
    if (infra && /DATACENTER|HOSTING/i.test(infra)) signals.push({ type: "hosting", value: true, source: "spur", detail: infra });
    if (infra && /MOBILE/i.test(infra)) signals.push({ type: "mobile", value: true, source: "spur", detail: infra });

    return {
      found: true,
      facts: prune({
        asn: num(as.number),
        as_name: str(as.organization),
        org: str(b.organization),
        country: str(loc.country),
        city: str(loc.city),
        region: str(loc.state),
        usage_type: infra,
        tags: strs(b.risks),
      }),
      signals,
      raw: prune({
        risks: strs(b.risks),
        services: strs(b.services),
        client_types: strs(client.types),
        client_behaviors: strs(client.behaviors),
        client_count: num(client.count),
        client_countries: num(client.countries),
        client_spread: num(client.spread),
      }),
    };
  },
};
