<!-- Generated from the repository README by scripts/build.mjs. Edit ../README.md instead. -->
<p align="center">
  <img src=".claude-plugin/icon.png" alt="" width="96">
</p>

<h1 align="center">IP Intelligence Plugin for Claude</h1>

<p align="center">
  IP enrichment for security responders, in Claude Code and the Claude desktop app.
</p>

<p align="center">
  <a href="https://github.com/sakshaminabox/ip-intel/blob/main/LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
  <img alt="Claude Code plugin" src="https://img.shields.io/badge/Claude%20Code-plugin-D97757">
  <img alt="Version 0.1.4" src="https://img.shields.io/badge/version-0.1.4-informational">
  <img alt="Node 18.17 or later" src="https://img.shields.io/badge/node-%E2%89%A518.17-339933?logo=node.js&logoColor=white">
  <a href="https://github.com/sakshaminabox/ip-intel/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/sakshaminabox/ip-intel/actions/workflows/ci.yml/badge.svg"></a>
</p>

---

ip-intel gives Claude facts about IP addresses, so it doesn't have to rely on what it
remembers. For any public IP it finds who owns it, where it routes, whether it is a Tor exit,
VPN, proxy or hosting, what past scans saw on it, and what reputation services report. Each
fact names its source, so Claude can weigh the evidence and you can check its reasoning.

It is built for security responders, whether that's an analyst triaging with Claude by hand or
an automated agent doing first-pass alert triage. Every lookup uses the same sources and
returns the same structure. Two analysts, or an analyst and an agent, get the same facts about
an IP, instead of each session checking whichever source it happens to pick. In a SOC, that
means consistent triage notes, and the team's paid sources such as VirusTotal or Spur are
checked every time rather than only when someone remembers.

### Example use case

An alert says a user signed in from London, then from Singapore 40 minutes later.
Claude looks up the Singapore address, finds a commercial VPN exit on a hosting provider with
no abuse history, and reports that this is most likely the user on a VPN rather than a second
location. It names the source behind each point and lists which services saw the lookup.

```mermaid
flowchart LR
  A[Analyst or triage agent] -->|asks about an IP| C[Claude]
  C -->|ip_lookup| P[ip-intel<br/>runs on your machine]
  P --> L[Local lists<br/>Tor exits, VPN ranges]
  P --> F[Free services<br/>RDAP, Team Cymru,<br/>InternetDB, GreyNoise]
  P --> K[Your API keys<br/>Spur, AbuseIPDB, VirusTotal,<br/>IPinfo, Shodan]
  P -->|facts, signals, sources,<br/>who saw the lookup| C
  C -->|evidence-based answer| A
```

### Source code

The MCP server the plugin runs, `server/ip-intel.mjs` in the plugin folder, is generated, not
hand-written. It is the TypeScript in
[`src/`](https://github.com/sakshaminabox/ip-intel/tree/main/src) bundled by esbuild,
unminified, with the license text of every bundled package at the end. About 65 KiB of it is
ip-intel's own code. The rest is the MCP SDK, zod and ajv. To check it, clone the repository at
the release tag and run `npm ci && npm run build`: the result matches the committed file byte
for byte, and CI checks this on every commit.

## Install

### Claude Code

In Claude Code, run these two commands:

```
/plugin marketplace add sakshaminabox/ip-intel
/plugin install ip-intel@sakshamanand
```

The first command adds this repository as a plugin catalog called `sakshamanand`. Claude Code
downloads it from GitHub for you, so there's nothing to clone. The second command installs
ip-intel from that catalog.

Claude Code needs Node.js 18.17 or later. If you don't have it, see
[Prerequisites](#prerequisites-installing-nodejs).

If you'd rather install from your own copy, for example to review the code first, clone the
repository and point Claude Code at the folder:

```
git clone https://github.com/sakshaminabox/ip-intel.git
```

Then in Claude Code:

```
/plugin marketplace add /path/to/ip-intel
/plugin install ip-intel@sakshamanand
```

### Claude desktop app

Download `ip-intel.mcpb` from the
[latest release](https://github.com/sakshaminabox/ip-intel/releases) and double-click it to
install. The desktop app includes Node.js, so there's nothing else to set up.

### Settings

You're asked for these when the plugin is enabled. All are optional, and the defaults work for
a first run. To change them later, see [API keys and settings](#api-keys-and-settings).

| Setting | Default | What it does |
|---|---|---|
| API keys (AbuseIPDB, Spur, VirusTotal, GreyNoise, Shodan, IPinfo) | blank | Turns on that source. A 1Password or Keychain reference is recommended over the key itself |
| Local lookups only | false | Checks only lists stored on your computer, so no IP is sent to any service |
| Allow live reverse DNS lookups | false | Looks up hostnames live. The IP's owner may see these queries |
| Sources to switch off | none | Comma-separated source ids to never use |
| Reuse results for (minutes) | 60 | Repeat questions about the same IP reuse the earlier result. Kept in memory only |

## Using it

Claude uses ip-intel on its own when IP addresses come up in an investigation, so most of the
time you don't need to do anything. If you want to drive it directly, these work well:

- `Who owns 171.25.193.25?`
- `Here are last night's failed logins. Anything stand out?` (paste the logs)
- `Enrich these IOCs and tell me which ones matter` (paste a list)
- `Look up 185.220.101[.]1 locally only`
- `Which domains have pointed at 1.1.1.1?` (passive DNS, needs a VirusTotal key)
- `What sources does ip-intel have turned on?`

Defanged addresses (`1.2.3[.]4`, `1[.]2[.]3[.]4`, `2001:db8[:]:1`), ports, bracketed IPv6 and
duplicates are all handled, so paste IPs as you have them.

There are also two commands: `/ip-intel:lookup <ips> [local] [full]` for a quick assessment,
and `/ip-intel:setup` to see which sources are on and add keys.

## Sources

| Id | Source | Key | Who sees the lookup |
|---|---|---|---|
| `tor-exit` | Tor Project exit list (IPv4) | No | Nobody, checked locally |
| `x4b-vpn` | X4BNet VPN and datacenter ranges | No | Nobody, checked locally |
| `cymru` | Team Cymru IP-to-ASN | No | The service |
| `rdap` | Regional internet registries (RDAP) | No | The service |
| `internetdb` | Shodan InternetDB (non-commercial use) | No | The service |
| `greynoise` | GreyNoise (IPv4) | Optional, about 10/day without | The service |
| `spur` | Spur | Paid | The service |
| `abuseipdb` | AbuseIPDB | Free tier, 1,000/day | The service |
| `virustotal` | VirusTotal | Free tier (4/minute, non-commercial) | The service |
| `ipinfo` | IPinfo | Free tier | The service |
| `shodan` | Shodan | Paid | The service |
| `ptr` | Live reverse DNS | No, off by default | Possibly the IP's owner |

Want a source that isn't listed?
[Open an issue](https://github.com/sakshaminabox/ip-intel/issues/new) with the service name and
a link to its API documentation.

## Who sees your lookups

Looking up an IP tells each service which address you're investigating. Usually that doesn't
matter. Sometimes it does, for example when the infrastructure's operator might notice the
interest, or when your organisation limits which services can receive investigation data. So:

- Every result includes `disclosed_to`, the services that received that query.
- Private and special-purpose addresses (RFC 1918, loopback, CGNAT, link-local, documentation,
  multicast, reserved and similar) are never sent anywhere.
- Local lookups only checks just the Tor and VPN/datacenter lists on your computer. You
  learn whether an address is a known Tor exit or VPN, but not who owns it or its reputation.
  As a setting, Claude can't override it. You can also ask for one local-only lookup.
- Live reverse DNS is off unless you allow it, because the IP's owner may receive the query.
- Any source can be switched off, and lookup results are never written to disk.

## API keys and settings

You can add or change keys at any time. Don't paste keys into a chat with Claude.

### Step 1: store the key (recommended)

Keep the key in 1Password or the macOS Keychain and give ip-intel a reference to it. ip-intel
reads the key only when a lookup needs it and holds it in memory.

For 1Password, install the CLI (`brew install 1password-cli`) and turn on Settings > Developer >
Integrate with 1Password CLI in the 1Password app. Then open the item, click the arrow next to
the key's field and choose Copy Secret Reference. It looks like
`op://Private/AbuseIPDB/credential`. You'll confirm with Touch ID the first time it's used.

For the macOS Keychain, run this in Terminal. It asks for the key, so it isn't shown on screen
or saved in your shell history:

```
security add-generic-password -s ip-intel -a abuseipdb -w
```

The reference is then `keychain:ip-intel/abuseipdb`.

You can also paste the key itself. Claude Code stores it masked in your system's secure store.

### Step 2: enter it in ip-intel

In Claude Code, type `/plugin`, open the Installed tab, select IP Intel and choose Configure
options. Select the field, press Enter, paste the reference or key, choose Save, then run
`/reload-plugins`.

In the Claude desktop app, open Settings > Extensions > IP Intel.

To check it worked, ask Claude `What sources does ip-intel have turned on?`.

<details>
<summary>Other ways to provide keys</summary>

| Option | Example | Notes |
|---|---|---|
| Environment variable | `IP_INTEL_ABUSEIPDB_KEY=...` (also `_SPUR_`, `_VIRUSTOTAL_`, `_GREYNOISE_`, `_SHODAN_`, `_IPINFO_`) | Set in the environment Claude Code starts from |
| Config file | `~/.config/ip-intel/config.json` | See [config.example.json](https://github.com/sakshaminabox/ip-intel/blob/main/config.example.json). Use references, and `chmod 600` the file |

Both accept references. If a key is set in more than one place, plugin settings win, then
environment variables, then the config file.
</details>

## Troubleshooting

- ip-intel's tools are missing in Claude Code: Node.js is missing, too old, or not on the PATH
  Claude Code uses. See [Prerequisites](#prerequisites-installing-nodejs).
- A source showing `no API key` needs a key. See [API keys and settings](#api-keys-and-settings).
- A source showing `rate limited` pauses itself until the provider's limit resets.
- If settings text looks out of date after an update, run `/reload-plugins`.

## Prerequisites: installing Node.js

Only needed for Claude Code; the desktop app includes it. Run these in your computer's
terminal (the Terminal app on a Mac), not in the Claude prompt. In Claude Code you can also
prefix a command with `!`, for example `!brew install node`.

1. Check: `node --version`. If it shows `v18.17.0` or higher, you're done.
2. Install:
   - macOS with [Homebrew](https://brew.sh): `brew install node`
   - Windows: `winget install OpenJS.NodeJS.LTS`
   - Linux: your package manager (check it's 18.17 or later) or [nvm](https://github.com/nvm-sh/nvm)
   - Anything else: the LTS installer from [nodejs.org](https://nodejs.org)
3. Open a new terminal, confirm with `node --version`, then run `/reload-plugins` in Claude Code.

ip-intel can't check for Node when a session starts, because Anthropic's plugin directory doesn't
allow startup scripts. If its tools don't appear, ask Claude to help set up ip-intel.

## Development

```
npm install && npm test        # unit tests
npm run build                  # bundles src/ into plugin/server/ip-intel.mjs (committed)
npm run pack:mcpb              # builds the desktop extension
claude plugin validate ./plugin --profile directory
```

The plugin users receive is the `plugin/` folder: the bundled server, skills, hook and its own
copies of this README and the license files, all generated or kept there by `npm run build`.
The TypeScript source is in `src/`. Each source is one adapter in `src/providers/`. [DESIGN.md](https://github.com/sakshaminabox/ip-intel/blob/main/DESIGN.md) covers the architecture
and how to add a source.

## Disclaimer

ip-intel is an independent, open-source project to help security responders. It is not
affiliated with, endorsed by or sponsored by Anthropic or any of the services it supports,
including the Tor Project, X4BNet, Team Cymru, the regional internet registries, Shodan,
GreyNoise, Spur, AbuseIPDB, VirusTotal and IPinfo. Product names and trademarks belong to their
owners. Each service has its own terms of use, and you are responsible for using your keys
within them.

ip-intel was developed with the assistance of Claude. Care has gone into making it accurate,
but its results are not definitive: a source can be wrong or out of date, and Claude's analysis
can be mistaken. As with any investigation, confirm important findings with more than one
source.

See [PRIVACY.md](https://github.com/sakshaminabox/ip-intel/blob/main/PRIVACY.md) for what leaves your machine and [SECURITY.md](https://github.com/sakshaminabox/ip-intel/blob/main/SECURITY.md) to
report a vulnerability.

## License

Copyright 2026 Saksham Anand. Licensed under the [Apache License 2.0](https://github.com/sakshaminabox/ip-intel/blob/main/LICENSE).
