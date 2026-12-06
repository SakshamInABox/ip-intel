// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

import { checkStatus } from "../http.js";
import { ProviderError, type Provider, type Signal } from "../types.js";
import { obj, parseAsn, prune, str, strs } from "./util.js";

export const ipinfo: Provider = {
  id: "ipinfo",
  name: "IPinfo",
  exposure: "third-party",
  tier: "keyed",
  keyId: "ipinfo",
  minIntervalMs: 100,
  terms: "Free token gives ASN and country (Lite). Paid plans add city, hosting/anonymous flags, privacy detail and abuse contacts.",
  homepage: "https://ipinfo.io/",
  supports: () => true,
  async lookup(ip, ctx) {
    const token = encodeURIComponent((await ctx.getKey("ipinfo")) ?? "");
    let r = await ctx.fetchJson(`https://ipinfo.io/${ip.ip}/json?token=${token}`);
    let api = "core";
    if (r.status === 401 || r.status === 403) {
      // Lite-only tokens are served from a separate endpoint.
      r = await ctx.fetchJson(`https://api.ipinfo.io/lite/${ip.ip}?token=${token}`);
      api = "lite";
    }
    checkStatus(r, "IPinfo");
    const b = obj(r.body);
    if (r.status === 404 || b.bogon === true) return { found: false, facts: {}, signals: [] };
    if (!b.ip) throw new ProviderError("IPinfo returned an unexpected response.", "parse");

    const asnObj = obj(b.asn);
    const privacy = obj(b.privacy);
    const signals: Signal[] = [];
    const flag = (type: Signal["type"], v: unknown, detail?: string) => {
      if (typeof v === "boolean") signals.push({ type, value: v, source: "ipinfo", detail });
    };
    if (Object.keys(privacy).length) {
      flag("vpn", privacy.vpn, str(privacy.service));
      flag("proxy", privacy.proxy);
      flag("tor_exit", privacy.tor);
      flag("relay", privacy.relay);
      flag("hosting", privacy.hosting);
    } else {
      flag("anonymizer", b.is_anonymous);
      flag("hosting", b.is_hosting);
    }
    if (b.is_mobile === true) flag("mobile", true);

    // Legacy "org": "AS15169 Google LLC"
    const orgStr = str(b.org);
    const asn = parseAsn(asnObj.asn) ?? parseAsn(b.asn) ?? parseAsn(orgStr);
    const asName = str(asnObj.name) ?? str(b.as_name) ?? orgStr?.replace(/^AS\d+\s*/i, "");

    return {
      found: true,
      facts: prune({
        asn,
        as_name: asName,
        prefix: str(asnObj.route),
        country: str(b.country_code) ?? str(b.country),
        city: str(b.city),
        region: str(b.region),
        hostnames: str(b.hostname) ? [str(b.hostname)!] : undefined,
        usage_type: str(asnObj.type) ?? str(obj(b.company).type),
        abuse_email: str(obj(b.abuse).email),
        domains: strs(obj(b.domains).domains, 10),
      }),
      signals,
      raw: prune({ api, as_domain: str(asnObj.domain) ?? str(b.as_domain), company: str(obj(b.company).name), anycast: b.anycast ?? b.is_anycast }),
    };
  },
};
