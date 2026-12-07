# ip-intel design

Status: v0.1.0 · Author: Saksham Anand · December 2026

## Goals

1. **Useful with no setup.** Free sources answer the common questions (who owns this, is it
   Tor, a VPN or hosting, what has been seen on it) as soon as the plugin is installed.
2. **Bring your own keys.** Analysts add AbuseIPDB, Spur, VirusTotal, GreyNoise, Shodan or
   IPinfo, and each one adds evidence without changing the workflow.
3. **Built for Claude.** Output is structured evidence Claude reasons over during an
   investigation. A human-readable verdict is optional and comes from the skill, not the
   server.
4. **Be clear about disclosure.** A lookup tells each service which IP the user is
   investigating. So never send private addresses, always show which services saw a lookup,
   run nothing the IP's owner could see without an explicit opt-in, and keep keys away from
   the model.
5. **Free to run and set and forget.** No hosted service: the plugin runs locally from a
   public GitHub repository.

Non-goals for v1: hosted or remote MCP for claude.ai web, domain, hash or URL enrichment,
persisting investigation history, and automated blocking.

## Architecture

```
Claude Code / Claude desktop
   │  stdio (MCP)
   ▼
plugin/server/ip-intel.mjs   one bundled file, no npm install at runtime
   ├─ ip.ts         parse, refang, IPv4-mapped unwrap, special-purpose ranges, RangeSet
   ├─ config.ts     settings precedence, KeyStore (lazy resolution, redaction)
   ├─ secrets.ts    op:// and keychain: references via execFile
   ├─ lookup.ts     Engine: gating, pacing, cooldowns, cache, merge, conflicts, headline
   ├─ lists.ts      on-disk cache for public range lists
   └─ providers/*   one adapter per source, all implementing the same Provider interface
plugin/skills/ip-triage    how to use the tools, interpret signals, write a verdict
plugin/skills/setup        key setup without keys ever entering the chat
```

**Why a local MCP server and not a skill with scripts:** tools give Claude typed inputs and
structured results, keys stay in a process Claude never reads, rate limits and caching span
calls, and the same server runs in Claude Code (plugin) and the desktop app (`.mcpb`).

**Why one bundled file:** a plugin installs by cloning the repo, so a committed,
dependency-free bundle means no build step on the user's machine. CI rebuilds it and fails if
the committed file is stale, so reviewers can trust `src/`.

**Why call vendor APIs directly rather than vendor MCP servers:** most providers have no MCP
server, the ones that do differ in shape and auth, and depending on them would add processes
and supply-chain surface. One small adapter per provider keeps everything uniform.

## Provider contract

```ts
interface Provider {
  id; name; exposure: "local" | "third-party" | "owner-visible";
  tier: "free" | "free-with-key" | "keyed"; keyId?; minIntervalMs; terms; homepage;
  supports(ip): boolean;
  lookup(ip, ctx): Promise<{ found, facts, signals, raw? }>;
}
```

Adapters normalise into shared `facts` (asn, prefix, country, org, abuse_email, hostnames,
domains, open_ports, vulns, tags and so on) and `signals` (`tor_exit`, `vpn`, `proxy`,
`residential_proxy`, `relay`, `anonymizer`, `hosting`, `mobile`, `mass_scanner`,
`benign_service`, `abuse_reports`, `av_detections`, `known_vulns`, `open_ports`). Each signal
carries its `source` and an optional `detail` such as the operator name or report counts.

Adapters only emit a negative (`value: false`) when the source is authoritative for it (Tor
list, Spur, GreyNoise). Partial community lists only emit positives.

## Exposure model

| Level | Meaning | Sources | Gate |
|---|---|---|---|
| local | nothing about the IP leaves the machine | tor-exit, x4b-vpn | always allowed |
| third-party | the provider learns the IP was queried; the IP itself is not contacted | cymru, rdap, internetdb, greynoise, spur, abuseipdb, virustotal, ipinfo, shodan | off with local lookups only |
| owner-visible | the query can reach infrastructure the IP's owner runs, so they could see it | ptr | needs `allow_live_reverse_dns` ("Allow live reverse DNS lookups") and local lookups only off |

Gates apply in this order: IP support, disabled sources, local lookups only (setting, or per call),
owner-visible opt-in, key presence, then rate-limit cooldown. Settings are a ceiling. A tool
call can make a lookup more restrictive (`local_only: true`, a narrower `sources`) but never less
restrictive, so the model cannot override the user's privacy settings.

Special-purpose addresses are rejected before any gate runs, and every result lists
`disclosed_to`.

## Keys

Precedence: plugin settings (`userConfig`, `sensitive: true`, stored in the OS secure store)
are passed to the server as `CLAUDE_PLUGIN_OPTION_*`, then `IP_INTEL_*` environment variables, then
`~/.config/ip-intel/config.json`. Any value can be a literal or a reference:

- `op://vault/item/field`: `op read --no-newline`, which can prompt for Touch ID
- `keychain:service[/account]`: `security find-generic-password -w` (macOS)

References resolve on first use and live only in memory. Failures are recorded per key and
shown in `ip_intel_status` without any secret material. `KeyStore.redact()` scrubs resolved
keys, literal keys and `key=`/`token=` query parameters from every error string, and HTTP
error messages never include URLs.

Unsubstituted `${user_config.*}` placeholders count as unset. This keeps the server working
on hosts that do not supply plugin settings, where the config file and environment still
apply.

## Merge and output

- Single-valued facts use a per-field priority list. For example, ASN prefers Cymru (BGP
  origin) and country prefers geolocation providers over registry country.
- List facts are unioned with caps.
- `conflicts` reports a disagreement on ASN, on country, or on any boolean signal, with a note
  on why it may be legitimate.
- `headline` packs the most decision-relevant facts into one line for bulk triage.
- `compact` (the default) keeps tokens low. `full` adds per-source facts and trimmed raw
  fields.
- Empty or failed sources produce a notice that missing data is not a clean result.

## Rate limits and caching

- Each provider has a pacing slot (`minIntervalMs`), for example 15s for the VirusTotal free
  tier. A call that cannot get a slot within its time budget is reported as deferred, not
  silently dropped.
- An HTTP 429 puts the provider into cooldown, using `Retry-After` or 15 minutes.
- Results are cached in memory for `cache_ttl_minutes`, keyed by provider, IP and options.
  Errors are not cached, and investigated IPs are never written to disk.
- Public lists are cached on disk under `${CLAUDE_PLUGIN_DATA}` (Tor every 6h, X4B every 24h),
  with a stale copy used as a fallback.

## Runtime

The server needs Node.js 18.17 or later. The Claude desktop app ships Node, but Claude Code's
native installer doesn't, so some Claude Code users won't have it. A plugin can't install
software when it is installed, and shouldn't do so silently anyway. Instead:

- The `ip-triage` and `setup` skills tell Claude that missing ip-intel tools usually mean
  Node is missing, too old, or not on Claude Code's PATH, and how to help the user fix it.
  Up to 0.1.3 a `SessionStart` hook checked for Node at startup. It was removed because the
  plugin directory accepts command hooks only from Verified organizations, and only as plain
  scripts with no variables, command substitution or wildcards, which a version check needs.
- The server also refuses tool calls with a clear message on Node versions older than 18.17.

Alternatives considered, for a later version if Node turns out to be a common blocker:

| Option | Pros | Cons |
|---|---|---|
| Keep Node, explain a missing runtime through the skills (current) | One small cross-platform bundle, easy to review | Users without Node install it once |
| Prebuilt single-file binaries (`bun build --compile` or Node SEA) downloaded from GitHub Releases on first run | No runtime needed, same TypeScript source | About 60 MB per platform, so too big to commit; needs a small sh and PowerShell launcher, checksum verification, and runtime download of an executable, which reviewers will scrutinise |
| Rewrite in Go | Small static binaries (about 10 MB each) | Full rewrite; same launcher and distribution questions |
| Hosted remote MCP (for example Cloudflare Workers free tier) | Nothing to install, and works in claude.ai on the web | Users' keys pass through a server you run; keyless free tiers (GreyNoise, InternetDB) would be shared across all users; you operate a service |
| Bash with curl and jq | No Node | jq isn't on every system, no Windows support, and JSON-RPC in shell is fragile |

## Distribution

- **Claude Code:** the GitHub repository is both the marketplace and the plugin
  (`.claude-plugin/marketplace.json` with `source: "./"`). Users run
  `/plugin marketplace add sakshaminabox/ip-intel` and `/plugin install ip-intel@sakshamanand`.
- **Claude desktop:** a `.mcpb` bundle is built by the release workflow on each `v*` tag.
  Desktop supplies Node and a settings screen backed by the OS keychain.
- **Anthropic plugin directory:** the manifest includes listing fields (icon, docs, support,
  privacy, terms). `claude plugin validate . --profile directory` must pass before
  submission.

## Open questions and next steps

- Check whether the Claude desktop app loads plugins that declare `userConfig`. If it
  doesn't, the `.mcpb` path covers desktop users.
- GreyNoise enterprise schema: the parser follows the documented v3 shape and should be
  validated against a live paid key.
- Spur `operator` may be a string or an object depending on API version. Both are handled.
  Confirm against a live key.
- Candidate sources for v1.1: IPQualityScore, proxycheck.io, ipapi.is, Validin or
  SecurityTrails passive DNS, CIRCL pDNS, Censys, and connectors for threat intel platforms
  such as MISP or OpenCTI.
- Possible additions: domain and ASN pivots (`asn_lookup`), STIX export of results, and
  optional CSV output for bulk runs.
