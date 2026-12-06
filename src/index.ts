#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.
//
// ip-intel MCP server: multi-source IP enrichment for threat intelligence.
// https://github.com/sakshaminabox/ip-intel

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { loadSettings } from "./config.js";
import { VERSION } from "./http.js";
import { Engine } from "./lookup.js";
import { PROVIDERS } from "./providers/index.js";

const { settings, keys } = loadSettings();
const engine = new Engine(settings, keys);
const sourceIds = PROVIDERS.map((p) => p.id);

const server = new McpServer(
  { name: "ip-intel", version: VERSION },
  {
    instructions:
      "IP enrichment for threat intelligence. Use ip_lookup for one address, ip_bulk_lookup for several, ip_intel_status to see which sources are enabled. " +
      "Every lookup reports disclosed_to: the third parties that learned the IP was looked up. Private, reserved and other special-purpose addresses are never sent anywhere and are returned as not assessed. " +
      "Treat an empty or failed source as missing evidence, never as a clean result.",
  },
);

const text = (o: unknown) => ({ content: [{ type: "text" as const, text: JSON.stringify(o) }] });

// Older Node versions can start the server but lack fetch and other APIs the sources need.
const [major, minor] = process.versions.node.split(".").map(Number);
const runtimeProblem =
  major < 18 || (major === 18 && minor < 17) || typeof fetch !== "function"
    ? `ip-intel needs Node.js 18.17 or later, but this machine is running ${process.versions.node}. Upgrade Node (for example brew install node, or https://nodejs.org), then run /reload-plugins or restart Claude Code.`
    : undefined;
const guard =
  <A,>(fn: (args: A) => Promise<ReturnType<typeof text>>) =>
  async (args: A) =>
    runtimeProblem ? { ...text({ error: runtimeProblem }), isError: true } : fn(args);

const common = {
  sources: z
    .array(z.string())
    .optional()
    .describe(`Limit to these source ids (default: every enabled source). Ids: ${sourceIds.join(", ")}.`),
  local_only: z
    .boolean()
    .optional()
    .describe("true = check only the lists stored on this computer (Tor exits, VPN/datacenter ranges); the IP is not sent to any service. Use when the user wants the lookup kept on their machine."),
  include_pdns: z
    .boolean()
    .optional()
    .describe("Also fetch passive DNS (domains that resolved to the IP) from VirusTotal. Costs an extra request against a 4/min free quota."),
  detail: z
    .enum(["compact", "full"])
    .optional()
    .describe("compact (default) = merged summary, signals and per-source status. full = adds each source's own facts and trimmed raw fields."),
};

server.registerTool(
  "ip_lookup",
  {
    title: "Look up one IP address",
    description:
      "Enrich a single public IPv4 or IPv6 address (defanged forms like 1.2.3[.]4 are accepted): ASN and prefix, registry owner and abuse contact, geolocation, hostnames and domains, open ports and CVEs from past scans, " +
      "and anonymizer signals (Tor exit, VPN with operator, proxy, residential proxy, hosting), plus reputation (AbuseIPDB, VirusTotal, GreyNoise) when keys are configured. " +
      "Returns a one-line headline, a merged summary, every signal with its source, conflicts between sources, and disclosed_to listing which third parties saw the query.",
    inputSchema: { ip: z.string().describe("The IP address to look up."), ...common },
    annotations: { readOnlyHint: true, openWorldHint: true, idempotentHint: true },
  },
  guard(async ({ ip, sources, local_only, include_pdns, detail }) =>
    text(await engine.lookup(ip, { sources, localOnly: local_only, includePdns: include_pdns, detail }))),
);

server.registerTool(
  "ip_bulk_lookup",
  {
    title: "Look up several IP addresses",
    description:
      "Enrich up to 100 IP addresses in one call. Deduplicates, skips private/reserved addresses without sending them anywhere, and reports invalid entries. " +
      "Slow-quota sources (VirusTotal free tier: 4/min) are paced and may be deferred; pass sources to narrow the run when speed matters.",
    inputSchema: { ips: z.array(z.string()).min(1).max(100).describe("IP addresses; duplicates and defanged forms are fine."), ...common },
    annotations: { readOnlyHint: true, openWorldHint: true, idempotentHint: true },
  },
  guard(async ({ ips, sources, local_only, include_pdns, detail }) =>
    text(await engine.bulk(ips, { sources, localOnly: local_only, includePdns: include_pdns, detail }))),
);

server.registerTool(
  "ip_intel_status",
  {
    title: "Show ip-intel sources and settings",
    description:
      "List every source with whether it is enabled, what it discloses (local, third-party, owner-visible), whether a key is configured and where it comes from (never the key itself), list freshness, terms and rate limits. " +
      "Use before an investigation to know which evidence is available, or when a user asks how to add a source.",
    inputSchema: {},
    annotations: { readOnlyHint: true, openWorldHint: false, idempotentHint: true },
  },
  guard(async () => text(engine.status())),
);

const transport = new StdioServerTransport();
await server.connect(transport);
