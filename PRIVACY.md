# Privacy policy

ip-intel is open-source software that runs entirely on your own computer. Its author, Saksham
Anand, runs no server for it and receives no data from it: no telemetry, analytics, crash
reports or usage counts.

## What leaves your machine

When you, or Claude on your behalf, look up an IP address, ip-intel sends that address to the
data sources that are enabled. Only enabled sources are contacted, and every lookup result lists
them in `disclosed_to`.

| Source | Receives | Operator |
|---|---|---|
| cymru | the IP (as a DNS name), via your DNS resolver or Cloudflare DNS-over-HTTPS | Team Cymru |
| rdap | the IP | rdap.org, then the relevant regional internet registry |
| internetdb | the IP | Shodan |
| greynoise | the IP, plus your key if set | GreyNoise Intelligence |
| spur, abuseipdb, virustotal, ipinfo, shodan | the IP and your API key | each provider |
| ptr (off by default) | a reverse-DNS query, which may reach the IP owner's nameserver | the IP's operator |
| tor-exit, x4b-vpn | nothing about the IP. ip-intel downloads public lists and checks them locally | Tor Project, GitHub (X4BNet) |

Each provider handles what it receives under its own privacy policy and terms. Providers can
see your source IP address and, where you supplied one, the account behind your key.

Private, reserved and other special-purpose addresses are never sent to any source.

## What stays on your machine

- **API keys** stay in your operating system's secure store, password manager, environment or
  config file, wherever you chose to put them. ip-intel reads them into memory, sends each one
  only to its own provider, and redacts them from error messages. Keys are never included in
  tool output, so Claude does not see them.
- **Commands ip-intel runs on your machine.** ip-intel runs a local command only when you
  give it a key reference instead of a key, and only to read that key:
  - `op read <reference>` (the 1Password CLI) for an `op://Vault/Item/field` reference.
    1Password may ask you to approve it, for example with Touch ID.
  - `security find-generic-password` (built into macOS) for a `keychain:service/account`
    reference. macOS may ask you to allow access.

  Each command runs directly, without a shell, with your reference passed as plain arguments,
  and is stopped if it takes too long. The key it returns is used as described above. ip-intel runs
  no other local programs and installs nothing.
- **Lookup results** are cached in memory for the current session only. ip-intel never writes
  the IPs you investigate to disk.
- **Public range lists** (Tor exits, VPN and datacenter ranges) are cached in the plugin's
  data folder.

## Claude

Tool results, including the IPs you asked about and what the sources returned, are passed to
Claude as part of your conversation. Your agreement with Anthropic or your organisation
governs that data.

## Contact

Open an issue at https://github.com/sakshaminabox/ip-intel/issues, or see
https://sakshamanand.com.
