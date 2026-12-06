// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.
//
// Parser tests for keyed providers, using response shapes from each vendor's documentation.
// They check normalisation, not the live APIs.

import { test } from "node:test";
import assert from "node:assert/strict";
import { abuseipdb } from "../src/providers/abuseipdb.js";
import { greynoise } from "../src/providers/greynoise.js";
import { ipinfo } from "../src/providers/ipinfo.js";
import { shodan } from "../src/providers/shodan.js";
import { spur } from "../src/providers/spur.js";
import { virustotal } from "../src/providers/virustotal.js";
import type { HttpResult, ProviderContext } from "../src/types.js";

const ip = { ip: "203.0.113.7", version: 4 as const };

function ctx(routes: Record<string, HttpResult>, seen: Array<{ url: string; headers?: Record<string, string> }> = []): ProviderContext {
  return {
    getKey: async () => "TESTKEY",
    fetchJson: async (url, init) => {
      seen.push({ url, headers: init?.headers });
      const match = Object.keys(routes).find((k) => url.includes(k));
      return match ? routes[match] : { status: 404, body: {} };
    },
    lists: undefined as never,
    options: { includePdns: false },
  };
}

test("spur: tunnels, residential proxies and infrastructure", async () => {
  const seen: Array<{ url: string; headers?: Record<string, string> }> = [];
  const r = await spur.lookup(ip, ctx({
    "api.spur.us/v2/context": {
      status: 200,
      body: {
        ip: ip.ip,
        as: { number: 9009, organization: "M247 Europe SRL" },
        organization: "M247",
        infrastructure: "DATACENTER",
        location: { city: "Bucharest", state: "Bucuresti", country: "RO" },
        client: { proxies: ["OXYLABS_PROXY"], behaviors: ["TOR_PROXY_USER"], count: 12, countries: 3 },
        risks: ["TUNNEL", "CALLBACK_PROXY"],
        services: ["OPENVPN"],
        tunnels: [{ anonymous: true, operator: "NORD_VPN", type: "VPN" }],
      },
    },
  }, seen));
  assert.equal(seen[0].headers?.Token, "TESTKEY");
  assert.equal(r.facts.asn, 9009);
  assert.equal(r.facts.country, "RO");
  const types = r.signals.map((s) => `${s.type}:${s.value}`);
  assert.ok(types.includes("vpn:true"));
  assert.ok(types.includes("residential_proxy:true"));
  assert.ok(types.includes("hosting:true"));
  assert.match(r.signals.find((s) => s.type === "vpn")!.detail!, /NORD_VPN/);
});

test("spur: clean IP yields an explicit negative", async () => {
  const r = await spur.lookup(ip, ctx({ "api.spur.us": { status: 200, body: { ip: ip.ip, as: { number: 1 } } } }));
  assert.deepEqual(r.signals.map((s) => `${s.type}:${s.value}`), ["anonymizer:false"]);
});

test("abuseipdb: score, tor and usage type", async () => {
  const r = await abuseipdb.lookup(ip, ctx({
    "api.abuseipdb.com": {
      status: 200,
      body: { data: { ipAddress: ip.ip, abuseConfidenceScore: 100, countryCode: "NL", usageType: "Data Center/Web Hosting/Transit", isp: "Example BV", domain: "example.nl", hostnames: ["h.example.nl"], isTor: true, totalReports: 812, numDistinctUsers: 140, lastReportedAt: "2026-12-01T10:00:00+00:00" } },
    },
  }));
  const abuse = r.signals.find((s) => s.type === "abuse_reports")!;
  assert.equal(abuse.value, 100);
  assert.match(abuse.detail!, /812 reports from 140 users/);
  assert.ok(r.signals.some((s) => s.type === "tor_exit" && s.value === true));
  assert.ok(r.signals.some((s) => s.type === "hosting"));
  assert.deepEqual(r.facts.domains, ["example.nl"]);
});

test("virustotal: detections, cert SANs and optional passive DNS", async () => {
  const c = ctx({
    "/resolutions": { status: 200, body: { data: [{ attributes: { host_name: "evil.example", date: 1764547200 } }] } },
    "/api/v3/ip_addresses/": {
      status: 200,
      body: { data: { attributes: { asn: 64500, as_owner: "Example AS", country: "DE", network: "203.0.113.0/24", reputation: -12, last_analysis_stats: { malicious: 7, suspicious: 1, harmless: 60, undetected: 25, timeout: 0 }, last_https_certificate: { extensions: { subject_alternative_name: ["a.example", "b.example"] } } } } },
    },
  });
  c.options.includePdns = true;
  const r = await virustotal.lookup(ip, c);
  const av = r.signals.find((s) => s.type === "av_detections")!;
  assert.equal(av.value, 7);
  assert.match(av.detail!, /of 93 engines/);
  assert.ok(r.facts.domains!.includes("a.example"));
  assert.ok(r.facts.domains!.some((d) => d.startsWith("evil.example (seen 2025-12-01")));
});

test("ipinfo: paid privacy object and legacy org string", async () => {
  const r = await ipinfo.lookup(ip, ctx({
    "ipinfo.io/203.0.113.7/json": {
      status: 200,
      body: { ip: ip.ip, hostname: "vpn.example", city: "Amsterdam", region: "North Holland", country: "NL", org: "AS64500 Example Hosting", privacy: { vpn: true, proxy: false, tor: false, relay: false, hosting: true, service: "ExampleVPN" }, abuse: { email: "abuse@example.nl" } },
    },
  }));
  assert.equal(r.facts.asn, 64500);
  assert.equal(r.facts.as_name, "Example Hosting");
  assert.equal(r.facts.abuse_email, "abuse@example.nl");
  assert.ok(r.signals.some((s) => s.type === "vpn" && s.value === true && s.detail === "ExampleVPN"));
});

test("ipinfo: falls back to the Lite endpoint on 403", async () => {
  const seen: Array<{ url: string }> = [];
  const r = await ipinfo.lookup(ip, ctx({
    "ipinfo.io/203.0.113.7/json": { status: 403, body: {} },
    "api.ipinfo.io/lite": { status: 200, body: { ip: ip.ip, asn: "AS64500", as_name: "Example", country_code: "NL" } },
  }, seen));
  assert.equal(seen.length, 2);
  assert.equal(r.facts.asn, 64500);
  assert.equal(r.facts.country, "NL");
});

test("shodan: ports, vulns object form and tags", async () => {
  const r = await shodan.lookup(ip, ctx({
    "api.shodan.io": { status: 200, body: { ports: [443, 22, 22], vulns: { "CVE-2024-6387": {}, "CVE-2023-48795": {} }, tags: ["vpn"], asn: "AS64500", org: "Example", hostnames: ["x.example"], domains: ["example"], last_update: "2026-11-30T00:00:00" } },
  }));
  assert.deepEqual(r.facts.open_ports, [22, 443]);
  assert.equal(r.facts.vulns!.length, 2);
  assert.ok(r.signals.some((s) => s.type === "vpn"));
});

test("greynoise: enterprise v3 shape, then community fallback on 403", async () => {
  const v3 = await greynoise.lookup(ip, ctx({
    "/v3/ip/": {
      status: 200,
      body: {
        ip: ip.ip,
        internet_scanner_intelligence: { found: true, classification: "malicious", actor: "unknown", tor: false, vpn: true, vpn_service: "MULLVAD_VPN", tags: [{ name: "SSH Bruteforcer" }], metadata: { rdns: "scan.example", source_country_code: "SE" } },
        business_service_intelligence: { found: false },
      },
    },
  }));
  assert.ok(v3.signals.some((s) => s.type === "mass_scanner" && s.value === true));
  assert.ok(v3.signals.some((s) => s.type === "vpn" && s.detail === "MULLVAD_VPN"));
  assert.deepEqual(v3.facts.tags, ["SSH Bruteforcer"]);

  const fallback = await greynoise.lookup(ip, ctx({
    "/v3/ip/": { status: 403, body: {} },
    "/v3/community/": { status: 200, body: { ip: ip.ip, noise: false, riot: true, name: "Google Public DNS", classification: "benign" } },
  }));
  assert.ok(fallback.signals.some((s) => s.type === "benign_service" && s.detail === "Google Public DNS"));
});
