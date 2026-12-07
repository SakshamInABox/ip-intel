# Changelog

## 0.1.4 - 2026-12-07

Changes for Anthropic's plugin directory checks.

- Removed the SessionStart hook that checked for Node.js. The directory accepts command hooks
  only from Verified organizations, and only as plain scripts with no variables, command
  substitution or wildcards, which a version check needs. The `ip-triage` and `setup` skills
  now tell Claude how to recognise and help fix a missing or unreachable Node.js.
- Moved the plugin icon to `.claude-plugin/icon.png`.
- Plugin settings reach the server as `CLAUDE_PLUGIN_OPTION_*` instead of `IP_INTEL_CFG_*`.
  The plugin no longer passes `IP_INTEL_DATA_DIR`. The server reads `CLAUDE_PLUGIN_DATA`,
  which Claude Code sets for it. `IP_INTEL_*` variables you set yourself work as before.

## 0.1.3 - 2026-12-07

- README: a "Source code" section near the top explains that `server/ip-intel.mjs` is
  generated from `src/`, what it contains, and how to rebuild it and confirm it matches.

## 0.1.2 - 2026-12-07

- The plugin now lives in `plugin/`, and the marketplace points there. Installing ip-intel no
  longer copies the TypeScript source, tests, landing site or build tooling. Claude Code no
  longer runs `npm install` for it, which it did because `package.json` and
  `package-lock.json` sat in the plugin's root folder. The bundled server needs neither.
- `npm run build` also writes the plugin's copies of the README, LICENSE, NOTICE and
  `PRIVACY.md`, and CI checks that `plugin/` matches the source.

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
