// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

import type { Provider } from "../types.js";
import { abuseipdb } from "./abuseipdb.js";
import { cymru } from "./cymru.js";
import { greynoise } from "./greynoise.js";
import { internetdb } from "./internetdb.js";
import { ipinfo } from "./ipinfo.js";
import { torExit, x4bVpn } from "./lists.js";
import { ptr } from "./ptr.js";
import { rdap } from "./rdap.js";
import { shodan } from "./shodan.js";
import { spur } from "./spur.js";
import { virustotal } from "./virustotal.js";

/**
 * Every provider ip-intel knows about. To add one, write an adapter that implements
 * Provider (see types.ts), add it here, and if it needs a key add the key id to
 * KEY_IDS in config.ts and a userConfig entry in plugin.json and desktop/manifest.json.
 *
 * Order matters: earlier providers win when facts disagree (see FACT_PRIORITY in lookup.ts).
 */
export const PROVIDERS: Provider[] = [
  // local
  torExit,
  x4bVpn,
  // free, third-party
  cymru,
  rdap,
  internetdb,
  greynoise,
  // keyed, third-party
  spur,
  abuseipdb,
  virustotal,
  ipinfo,
  shodan,
  // visible to the IP's owner
  ptr,
];
