// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

import { Resolver } from "node:dns/promises";
import { expandV6 } from "../ip.js";
import { ProviderError, type Provider, type ProviderContext } from "../types.js";
import { arr, obj, prune, str } from "./util.js";

function reverseName(ip: string, version: 4 | 6): string {
  if (version === 4) return `${ip.split(".").reverse().join(".")}.origin.asn.cymru.com`;
  const nibbles = expandV6(ip).replace(/:/g, "").split("").reverse().join(".");
  return `${nibbles}.origin6.asn.cymru.com`;
}

/**
 * TXT lookup through the system resolver. Team Cymru answers NXDOMAIN for unrouted space,
 * so an empty NOERROR answer (ENODATA) or a resolver failure usually means the local
 * network filters TXT queries; in that case retry once over DNS-over-HTTPS (Cloudflare).
 */
async function txt(resolver: Resolver, name: string, ctx: ProviderContext, used: { doh: boolean }): Promise<string[] | undefined> {
  try {
    const records = await resolver.resolveTxt(name);
    return records.map((r) => r.join(""));
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === "ENOTFOUND") return undefined;
    used.doh = true;
    return doh(name, ctx);
  }
}

async function doh(name: string, ctx: ProviderContext): Promise<string[] | undefined> {
  const r = await ctx.fetchJson(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=TXT`, {
    headers: { Accept: "application/dns-json" },
  });
  if (r.status !== 200) throw new ProviderError(`DNS-over-HTTPS fallback returned HTTP ${r.status}.`, "network");
  const b = obj(r.body);
  if (b.Status === 3) return undefined; // NXDOMAIN
  const answers = arr(b.Answer)
    .map((a) => str(obj(a).data))
    .filter((d): d is string => !!d)
    .map((d) => d.replace(/^"|"$/g, "").replace(/" "/g, ""));
  return answers.length ? answers : undefined;
}

export const cymru: Provider = {
  id: "cymru",
  name: "Team Cymru IP-to-ASN (DNS)",
  exposure: "third-party",
  tier: "free",
  minIntervalMs: 0,
  terms: "Free community service. Queries go through your DNS resolver to Team Cymru (Cloudflare DNS-over-HTTPS fallback if TXT lookups are blocked). Country is the registry country, not geolocation.",
  homepage: "https://team-cymru.com/ip-asn-mapping",
  supports: () => true,
  async lookup(ip, ctx) {
    const resolver = new Resolver({ timeout: 4000, tries: 2 });
    const used = { doh: false };
    const via = () => (used.doh ? ["cloudflare-dns (DNS-over-HTTPS fallback for cymru)"] : undefined);
    const origin = await txt(resolver, reverseName(ip.ip, ip.version), ctx, used);
    if (!origin?.length) return { found: false, facts: {}, signals: [], alsoDisclosedTo: via() };
    // "15169 | 8.8.8.0/24 | US | arin | 2023-12-28" (multiple origins are space separated)
    // Prefer the most specific prefix when several records come back.
    const rows = origin
      .map((r) => r.split("|").map((s) => s.trim()))
      .sort((a, b) => Number(b[1]?.split("/")[1] ?? 0) - Number(a[1]?.split("/")[1] ?? 0));
    const [asnField, prefix, cc, registry, allocated] = rows[0];
    const asns = asnField.split(/\s+/).map(Number).filter(Number.isFinite);
    const asn = asns[0];
    let asName: string | undefined;
    if (asn) {
      const asRec = await txt(resolver, `AS${asn}.asn.cymru.com`, ctx, used);
      // "15169 | US | arin | 2000-03-30 | GOOGLE - Google LLC, US"
      asName = asRec?.[0]?.split("|")[4]?.trim() || undefined;
    }
    return {
      found: true,
      facts: prune({ asn, as_name: asName, prefix, registry: registry?.toUpperCase() }),
      signals: [],
      raw: prune({ origin_asns: asns, registry_country: cc, allocated }),
      alsoDisclosedTo: via(),
    };
  },
};
