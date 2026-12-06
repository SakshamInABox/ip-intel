// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

import { checkStatus } from "../http.js";
import type { Provider, Signal } from "../types.js";
import { num, obj, prune, str, strs } from "./util.js";

export const abuseipdb: Provider = {
  id: "abuseipdb",
  name: "AbuseIPDB",
  exposure: "third-party",
  tier: "keyed",
  keyId: "abuseipdb",
  minIntervalMs: 250,
  terms: "Free account key includes 1,000 checks a day. Reports are crowd-sourced and decay over time.",
  homepage: "https://www.abuseipdb.com/",
  supports: () => true,
  async lookup(ip, ctx) {
    const key = await ctx.getKey("abuseipdb");
    const url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${ip.ip}&maxAgeInDays=90`;
    const r = await ctx.fetchJson(url, { headers: { Key: key ?? "" } });
    checkStatus(r, "AbuseIPDB");
    const d = obj(obj(r.body).data);
    if (r.status === 404 || !d.ipAddress) return { found: false, facts: {}, signals: [] };
    const score = num(d.abuseConfidenceScore) ?? 0;
    const reports = num(d.totalReports) ?? 0;
    const users = num(d.numDistinctUsers) ?? 0;
    const usage = str(d.usageType);
    const signals: Signal[] = [
      {
        type: "abuse_reports",
        value: score,
        source: "abuseipdb",
        detail: `confidence ${score}%, ${reports} reports from ${users} users in 90d${d.lastReportedAt ? `, last ${str(d.lastReportedAt)?.slice(0, 10)}` : ""}`,
      },
    ];
    if (d.isTor === true) signals.push({ type: "tor_exit", value: true, source: "abuseipdb" });
    if (usage && /data center|hosting|transit/i.test(usage)) signals.push({ type: "hosting", value: true, source: "abuseipdb", detail: usage });
    if (usage && /mobile/i.test(usage)) signals.push({ type: "mobile", value: true, source: "abuseipdb", detail: usage });
    if (d.isWhitelisted === true) signals.push({ type: "benign_service", value: true, source: "abuseipdb", detail: "allowlisted by AbuseIPDB" });
    return {
      found: true,
      facts: prune({
        country: str(d.countryCode),
        isp: str(d.isp),
        usage_type: usage,
        hostnames: strs(d.hostnames),
        domains: str(d.domain) ? [str(d.domain)!] : undefined,
      }),
      signals,
      raw: prune({ abuseConfidenceScore: score, totalReports: reports, numDistinctUsers: users, lastReportedAt: str(d.lastReportedAt), isWhitelisted: d.isWhitelisted }),
    };
  },
};
