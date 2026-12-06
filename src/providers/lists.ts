// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

import type { ListSpec } from "../lists.js";
import type { Provider } from "../types.js";

const HOUR = 3_600_000;

export const TOR_LIST: ListSpec = {
  id: "tor-exit",
  urls: ["https://check.torproject.org/torbulkexitlist"],
  maxAgeMs: 6 * HOUR,
};

const X4B = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output";
export const VPN_LIST: ListSpec = {
  id: "x4b-vpn",
  urls: [`${X4B}/vpn/ipv4.txt`, `${X4B}/vpn/ipv6.txt`],
  maxAgeMs: 24 * HOUR,
};
export const DC_LIST: ListSpec = {
  id: "x4b-datacenter",
  urls: [`${X4B}/datacenter/ipv4.txt`, `${X4B}/datacenter/ipv6.txt`],
  maxAgeMs: 24 * HOUR,
};

export const torExit: Provider = {
  id: "tor-exit",
  name: "Tor Project exit list",
  exposure: "local",
  tier: "free",
  minIntervalMs: 0,
  terms: "Official Tor Project bulk exit list (IPv4), refreshed every 6 hours and checked locally.",
  homepage: "https://check.torproject.org/torbulkexitlist",
  supports: (ip) => ip.version === 4,
  async lookup(ip, ctx) {
    const list = await ctx.lists.get(TOR_LIST);
    const hit = list.set.has(ip);
    return {
      found: true, // the list was checked; the signal carries the answer
      facts: {},
      signals: [{ type: "tor_exit", value: hit, source: "tor-exit", detail: list.stale ? "list is stale" : undefined }],
    };
  },
};

export const x4bVpn: Provider = {
  id: "x4b-vpn",
  name: "X4BNet VPN and datacenter ranges",
  exposure: "local",
  tier: "free",
  minIntervalMs: 0,
  terms: "MIT-licensed community lists of known VPN provider and datacenter ranges, refreshed daily and checked locally. Coverage is partial; absence proves little.",
  homepage: "https://github.com/X4BNet/lists_vpn",
  supports: () => true,
  async lookup(ip, ctx) {
    const [vpn, dc] = await Promise.all([ctx.lists.get(VPN_LIST), ctx.lists.get(DC_LIST)]);
    const inVpn = vpn.set.has(ip);
    const inDc = dc.set.has(ip);
    const signals = [];
    // Only positive hits are reported: a miss in a partial list is not evidence of absence.
    if (inVpn) signals.push({ type: "vpn" as const, value: true, source: "x4b-vpn", detail: "known VPN provider range" });
    if (inDc) signals.push({ type: "hosting" as const, value: true, source: "x4b-vpn", detail: "known datacenter range" });
    return { found: true, facts: {}, signals };
  },
};
