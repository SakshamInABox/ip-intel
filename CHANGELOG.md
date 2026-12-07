# Changelog

## 0.1.1 - 2026-12-07

- Security: upgrade zod to 4.6.7 or later to fix GHSA-mrhx-c7xc-m3w5 (memory exhaustion when
  validating oversized constrained arrays, which applied to `ip_bulk_lookup`'s 100-IP limit).
- `PRIVACY.md` now lists the local commands ip-intel can run to read key references
  (1Password CLI and macOS Keychain).

## 0.1.0 - 2026-12-06

First release.

- MCP tools `ip_lookup`, `ip_bulk_lookup` and `ip_intel_status`.
- Free sources: Tor exit list, X4BNet VPN and datacenter ranges, Team Cymru, RDAP, Shodan
  InternetDB and GreyNoise Community.
- Keyed sources: Spur, AbuseIPDB, VirusTotal (with optional passive DNS), IPinfo, Shodan and
  GreyNoise v3.
- Privacy controls: special-purpose addresses are never sent, every result lists
  `disclosed_to`, plus local lookups only, switching sources off, and opt-in only for live
  reverse DNS.
- `/ip-intel:lookup` command and a SessionStart check that explains clearly when Node.js is
  missing, too old or not on Claude Code's PATH.
- Keys from plugin settings (OS secure store), 1Password `op://` and macOS `keychain:`
  references, environment variables or a config file.
- Skills: `ip-triage` and `setup`.
- Claude desktop extension (`.mcpb`).
