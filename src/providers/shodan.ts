// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

import { checkStatus } from "../http.js";
import type { Provider, Signal } from "../types.js";
import { nums, obj, parseAsn, prune, str, strs } from "./util.js";

export const shodan: Provider = {
  id: "shodan",
  name: "Shodan host API",
  exposure: "third-party",
  tier: "keyed",
  keyId: "shodan",
  minIntervalMs: 1000,
  terms: "Paid or membership key. Returns Shodan's stored scan history; it does not scan the host on lookup.",
  homepage: "https://developer.shodan.io/",
  supports: () => true,
  async lookup(ip, ctx) {
    const key = (await ctx.getKey("shodan")) ?? "";
    const r = await ctx.fetchJson(
      `https://api.shodan.io/shodan/host/${ip.ip}?minify=true&key=${encodeURIComponent(key)}`,
    );
    checkStatus(r, "Shodan");
    if (r.status === 404) return { found: false, facts: {}, signals: [] };
    const b = obj(r.body);
    const ports = nums(b.ports);
    const vulns = Array.isArray(b.vulns) ? strs(b.vulns, 50) : Object.keys(obj(b.vulns)).slice(0, 50);
    const tags = strs(b.tags);
    const signals: Signal[] = [];
    if (ports.length) signals.push({ type: "open_ports", value: ports.length, source: "shodan", detail: ports.slice(0, 15).join(",") });
    if (vulns.length) signals.push({ type: "known_vulns", value: vulns.length, source: "shodan" });
    if (tags.includes("vpn")) signals.push({ type: "vpn", value: true, source: "shodan", detail: "tag:vpn" });
    if (tags.includes("tor")) signals.push({ type: "tor_exit", value: true, source: "shodan", detail: "tag:tor" });
    if (tags.includes("cloud")) signals.push({ type: "hosting", value: true, source: "shodan", detail: "tag:cloud" });
    return {
      found: true,
      facts: prune({
        asn: parseAsn(b.asn),
        org: str(b.org),
        isp: str(b.isp),
        country: str(b.country_code),
        city: str(b.city),
        hostnames: strs(b.hostnames),
        domains: strs(b.domains),
        open_ports: ports,
        vulns,
        tags,
        last_seen: str(b.last_update),
      }),
      signals,
      raw: prune({ os: str(b.os), last_update: str(b.last_update) }),
    };
  },
};
