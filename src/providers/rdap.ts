// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

import { checkStatus } from "../http.js";
import type { Provider } from "../types.js";
import { arr, obj, prune, str, type Obj } from "./util.js";

/** Find the first entity (searching nested entities) with a role, and pull name and email from its vCard. */
function findEntity(entities: unknown, role: string): { name?: string; email?: string } | undefined {
  for (const e of arr(entities)) {
    const ent = obj(e);
    if (arr(ent.roles).includes(role)) {
      const vcard = arr(arr(ent.vcardArray)[1]);
      let name: string | undefined;
      let email: string | undefined;
      for (const prop of vcard) {
        const p = arr(prop);
        if (p[0] === "fn") name = str(p[3]);
        if (p[0] === "email" && !email) email = str(p[3]);
      }
      return { name, email };
    }
    const nested = findEntity(ent.entities, role);
    if (nested) return nested;
  }
  return undefined;
}

export const rdap: Provider = {
  id: "rdap",
  name: "RDAP (regional internet registries)",
  exposure: "third-party",
  tier: "free",
  minIntervalMs: 500,
  terms: "Free public registry data. Queries go via the rdap.org bootstrap redirector to the relevant RIR.",
  homepage: "https://about.rdap.org/",
  supports: () => true,
  async lookup(ip, ctx) {
    const r = await ctx.fetchJson(`https://rdap.org/ip/${ip.ip}`, {
      headers: { Accept: "application/rdap+json, application/json" },
    });
    checkStatus(r, "RDAP");
    if (r.status === 404) return { found: false, facts: {}, signals: [] };
    const b: Obj = obj(r.body);
    const abuse = findEntity(b.entities, "abuse");
    const registrant = findEntity(b.entities, "registrant");
    const start = str(b.startAddress);
    const end = str(b.endAddress);
    const cidr = arr(b.cidr0_cidrs)
      .map((c) => {
        const o = obj(c);
        const prefix = str(o.v4prefix) ?? str(o.v6prefix);
        return prefix && o.length !== undefined ? `${prefix}/${o.length}` : undefined;
      })
      .filter(Boolean)
      .join(", ");
    return {
      found: true,
      facts: prune({
        network_name: str(b.name),
        network_range: cidr || (start && end ? `${start} - ${end}` : undefined),
        country: str(b.country),
        org: registrant?.name,
        abuse_email: abuse?.email,
      }),
      signals: [],
      raw: prune({ handle: str(b.handle), name: str(b.name), type: str(b.type), port43: str(b.port43), start, end }),
    };
  },
};
