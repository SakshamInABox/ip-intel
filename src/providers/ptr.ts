// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

import { Resolver } from "node:dns/promises";
import { ProviderError, type Provider } from "../types.js";

/**
 * Live reverse DNS. Off by default: when an operator runs the reverse DNS zone for their
 * address space, their nameserver receives this query (via your resolver), so they could
 * see that someone looked the IP up. Most other sources already return cached hostnames.
 */
export const ptr: Provider = {
  id: "ptr",
  name: "Live reverse DNS (PTR)",
  exposure: "owner-visible",
  tier: "free",
  minIntervalMs: 0,
  terms: "Live DNS query that the IP owner's nameserver may receive. Runs only when \"Allow live reverse DNS lookups\" is on and local lookups only is off.",
  homepage: "https://datatracker.ietf.org/doc/html/rfc1035",
  supports: () => true,
  async lookup(ip) {
    const resolver = new Resolver({ timeout: 4000, tries: 1 });
    try {
      const names = await resolver.reverse(ip.ip);
      return { found: names.length > 0, facts: { hostnames: names.slice(0, 10) }, signals: [] };
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code === "ENOTFOUND" || code === "ENODATA") return { found: false, facts: {}, signals: [] };
      throw new ProviderError(`DNS error ${code ?? ""}`.trim(), code === "ETIMEOUT" ? "timeout" : "network");
    }
  },
};
