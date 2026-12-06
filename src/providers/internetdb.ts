// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

import { checkStatus } from "../http.js";
import type { Provider, Signal } from "../types.js";
import { nums, obj, prune, strs } from "./util.js";

export const internetdb: Provider = {
  id: "internetdb",
  name: "Shodan InternetDB",
  exposure: "third-party",
  tier: "free",
  minIntervalMs: 250,
  terms: "Free for non-commercial use (fine inside a company, not for building commercial products). Data is from Shodan's past scans, not a live scan.",
  homepage: "https://internetdb.shodan.io/",
  supports: () => true,
  async lookup(ip, ctx) {
    const r = await ctx.fetchJson(`https://internetdb.shodan.io/${ip.ip}`);
    checkStatus(r, "InternetDB");
    if (r.status === 404) return { found: false, facts: {}, signals: [] };
    const b = obj(r.body);
    const ports = nums(b.ports);
    const vulns = strs(b.vulns, 50);
    const tags = strs(b.tags);
    const signals: Signal[] = [];
    if (ports.length) signals.push({ type: "open_ports", value: ports.length, source: "internetdb", detail: ports.slice(0, 15).join(",") });
    if (vulns.length) signals.push({ type: "known_vulns", value: vulns.length, source: "internetdb" });
    if (tags.includes("vpn")) signals.push({ type: "vpn", value: true, source: "internetdb", detail: "tag:vpn" });
    if (tags.includes("proxy")) signals.push({ type: "proxy", value: true, source: "internetdb", detail: "tag:proxy" });
    if (tags.includes("tor")) signals.push({ type: "tor_exit", value: true, source: "internetdb", detail: "tag:tor" });
    if (tags.includes("cloud")) signals.push({ type: "hosting", value: true, source: "internetdb", detail: "tag:cloud" });
    return {
      found: true,
      facts: prune({ hostnames: strs(b.hostnames), open_ports: ports, vulns, tags }),
      signals,
      raw: prune({ cpes: strs(b.cpes) }),
    };
  },
};
