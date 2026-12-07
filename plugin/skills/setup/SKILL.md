---
name: setup
description: Set up or troubleshoot ip-intel. See which IP enrichment sources are on, add API keys for AbuseIPDB, Spur, VirusTotal, GreyNoise, Shodan or IPinfo, store keys in 1Password or macOS Keychain, turn on local lookups only, or fix a source that errors. Use when the user asks how to configure ip-intel, add or rotate a key, or why a source is missing or failing.
---

# ip-intel setup

## Golden rule

**Never ask the user to paste an API key into this conversation**, and never put one in a
command you run. Keys typed into chat end up in transcripts and logs. If a user pastes one
anyway, don't repeat it. Tell them it is now in the chat history and that they should rotate it
with the provider, then continue with the setup below.

## Step 1: see the current state

Call `ip_intel_status`. Summarise briefly:
- which sources are enabled, and which are off and why (no key, switched off, local lookups only)
- any key with `state: error`, with its message
- config warnings (for example a config file holding literal keys)

## Step 2: store the key and enter it

**Recommend a reference over the key itself.** The user stores the key in 1Password or the
macOS Keychain, and enters a reference in the plugin's key field:

- **1Password:** `op://<vault>/<item>/<field>`, for example `op://Private/AbuseIPDB/credential`.
  One-off setup in the user's terminal: `brew install 1password-cli`, then turn on 1Password >
  Settings > Developer > Integrate with 1Password CLI, so unlocking uses Touch ID. That
  setting also makes **Copy Secret Reference** appear in the menu next to each field in the
  1Password app. Alternatively, `op item get "<item>" --format json --fields <field>` prints the
  `reference` value.
- **macOS Keychain:** the user runs this in their own terminal. It prompts for the key, so it
  never appears on screen or in shell history:
  `security add-generic-password -s ip-intel -a abuseipdb -w`
  The reference is then `keychain:ip-intel/abuseipdb`.

Pasting the key itself into the field also works. Claude Code stores it masked in the OS
secure store (Keychain on macOS), not in `settings.json`.

**Where to enter it:** in Claude Code, `/plugin` > **Installed** tab > **IP Intel** >
**Configure options**, select the field, press Enter, paste, select **Save**, then run
`/reload-plugins`. In the Claude desktop app, Settings > Extensions > IP Intel > settings.
The key is only ever held in the server's memory, and Claude never sees it.

**Fallbacks:** `IP_INTEL_ABUSEIPDB_KEY` (and `_SPUR_`, `_VIRUSTOTAL_`, `_GREYNOISE_`,
`_SHODAN_`, `_IPINFO_`) in the environment Claude Code starts from, or
`~/.config/ip-intel/config.json` (see `config.example.json` in the repository) with references
rather than keys, and `chmod 600` on the file. Precedence: plugin settings, then environment,
then config file.

## Step 3: where to get keys

| Source | Free option | Sign-up |
|---|---|---|
| AbuseIPDB | Yes, 1,000 checks a day | https://www.abuseipdb.com/register |
| VirusTotal | Yes, 4 a minute, non-commercial | https://www.virustotal.com/gui/join-us |
| IPinfo | Yes, Lite (ASN and country) | https://ipinfo.io/signup |
| GreyNoise | Community works without a key | https://viz.greynoise.io/signup |
| Spur | Paid | https://spur.us/ |
| Shodan | Paid or membership | https://account.shodan.io/register |

## Step 4: privacy settings

A lookup tells each service which IP the user is investigating. These settings control that:

- **Local lookups only (default off):** only the lists stored on the computer are checked
  (Tor exit list, known VPN and datacenter ranges). No looked-up IP is sent anywhere, but
  ownership, ASN, location and reputation results are lost. Claude can't switch it off per
  lookup.
- **Allow live reverse DNS lookups (default off):** looks up hostnames live. The IP's owner
  may receive that query if they run their own reverse DNS server. Other sources already
  return hostnames, so most users leave this off.
- **Sources to switch off (default none):** a comma-separated list of ids to never use, for
  example a service their organisation hasn't approved.
- **Reuse results for (default 60 minutes):** repeat questions about the same IP reuse the
  earlier result instead of looking it up again. Kept in memory only.

## Step 5: verify

After a restart, call `ip_intel_status` again. A reference shows `state: not yet resolved`
until first use, which is expected. Then run `ip_lookup` on a known address such as `1.1.1.1`
and confirm the new source reports `ok`.

## Troubleshooting

- ip-intel tools are missing: the server needs Node.js 18.17 or later on Claude Code's PATH,
  and ip-intel has no startup check to report this, because the plugin directory doesn't
  allow startup scripts. Ask the user to run `node --version` in their terminal. If Node is
  missing or older than 18.17, the install runs in the user's terminal, not in a Claude
  prompt: for example `brew install node` on a Mac with Homebrew, `winget install
  OpenJS.NodeJS.LTS` on Windows, or the LTS installer from nodejs.org. If the version is fine,
  Claude Code was probably opened from an app and doesn't see a Node installed with nvm, fnm
  or asdf: start Claude Code from a terminal where `node` works, or with nvm run
  `nvm alias default node`. Offer to run a command for them only if they agree, then tell
  them to run `/reload-plugins` or restart Claude Code.
- `rejected the API key or plan (HTTP 401/403)`: wrong key, expired plan, or (GreyNoise) a
  free key on the paid endpoint, which falls back to community automatically.
- `'op' is not installed` / `failed`: install the 1Password CLI, turn on app integration, and
  check that the reference path matches the item.
- `rate limit reached`: the source pauses itself until the provider's reset time.
- Changes not showing: restart the Claude session, because keys load when the server starts.

---
ip-intel by Saksham Anand (https://sakshamanand.com) · Apache-2.0 · https://github.com/sakshaminabox/ip-intel
