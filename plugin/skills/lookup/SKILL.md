---
name: lookup
description: Look up one or more IP addresses with ip-intel and give a short assessment backed by evidence. Run as /ip-intel:lookup followed by IPs, optionally with "local" or "full".
argument-hint: "<ip> [more ips] [local] [full]"
disable-model-invocation: true
---

Look up these IP addresses with ip-intel: $ARGUMENTS

1. Take every IP address from the arguments. Defanged forms such as `1.2.3[.]4` are fine.
   If the arguments include the word `local`, set `local_only: true`. If they include `full`,
   set `detail: "full"`. If there are no IPs, ask for one and stop.
2. Use `ip_lookup` for one IP, or a single `ip_bulk_lookup` call for several.
3. Reply using the format in the ip-intel:ip-triage skill:
   - For one IP, give a one-line assessment with a confidence level, then evidence (naming the
     source for each point), infrastructure (ASN, prefix, country, abuse contact) and gaps.
   - For several IPs, give a table (IP, assessment, key evidence, ASN and country), then a line
     on any that need attention.
4. End with a line naming the services that saw the lookup (`disclosed_to`), and say if any
   addresses were private or invalid and therefore not looked up.

Keep it short. Don't paste raw JSON unless the user asked for `full`.
