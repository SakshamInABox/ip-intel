// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

/**
 * How much a lookup discloses, and to whom.
 * - local: answered from data already on disk. Nobody learns which IP you asked about.
 * - third-party: the provider learns you asked about this IP. The IP itself is not contacted.
 * - owner-visible: the query can reach infrastructure the IP's owner runs (for example
 *   their reverse-DNS nameserver), so they could see that someone looked the IP up.
 */
export type Exposure = "local" | "third-party" | "owner-visible";

export type KeyId =
  | "abuseipdb"
  | "spur"
  | "virustotal"
  | "greynoise"
  | "shodan"
  | "ipinfo";

export interface ParsedIp {
  /** Canonical text form (IPv4-mapped IPv6 is unwrapped to IPv4). */
  ip: string;
  version: 4 | 6;
}

export interface Facts {
  asn?: number;
  as_name?: string;
  prefix?: string;
  country?: string;
  city?: string;
  region?: string;
  registry?: string;
  network_name?: string;
  network_range?: string;
  org?: string;
  isp?: string;
  usage_type?: string;
  abuse_email?: string;
  hostnames?: string[];
  domains?: string[];
  open_ports?: number[];
  vulns?: string[];
  tags?: string[];
  first_seen?: string;
  last_seen?: string;
}

export type SignalType =
  | "tor_exit"
  | "vpn"
  | "proxy"
  | "residential_proxy"
  | "relay"
  | "anonymizer"
  | "hosting"
  | "mobile"
  | "mass_scanner"
  | "benign_service"
  | "abuse_reports"
  | "av_detections"
  | "known_vulns"
  | "open_ports";

export interface Signal {
  type: SignalType;
  /** true / false for flags, a number for scores and counts. */
  value: boolean | number;
  source: string;
  /** Short qualifier, e.g. operator name, classification, report count. */
  detail?: string;
}

export interface ProviderData {
  found: boolean;
  facts: Facts;
  signals: Signal[];
  /** Trimmed provider response, only returned when detail=full. */
  raw?: unknown;
  /** Extra services that saw this query, beyond the provider itself (e.g. a DNS-over-HTTPS fallback). */
  alsoDisclosedTo?: string[];
}

export interface ProviderContext {
  getKey(id: KeyId): Promise<string | undefined>;
  fetchJson(url: string, init?: FetchInit): Promise<HttpResult>;
  lists: import("./lists.js").ListCache;
  options: LookupOptions;
}

export interface FetchInit {
  headers?: Record<string, string>;
  /** Provider-specific timeout override in ms. */
  timeoutMs?: number;
}

export interface HttpResult {
  status: number;
  body: unknown;
  retryAfterSec?: number;
}

export interface LookupOptions {
  includePdns: boolean;
}

export interface Provider {
  id: string;
  name: string;
  exposure: Exposure;
  /** free = no key, free-with-key = works keyless but better with a key, keyed = needs a key. */
  tier: "free" | "free-with-key" | "keyed";
  keyId?: KeyId;
  /** Minimum gap between calls, to stay inside free-tier limits. */
  minIntervalMs: number;
  /** One line on terms of use or limits, shown in ip_intel_status. */
  terms: string;
  homepage: string;
  supports(ip: ParsedIp): boolean;
  lookup(ip: ParsedIp, ctx: ProviderContext): Promise<ProviderData>;
}

export class ProviderError extends Error {
  constructor(
    message: string,
    readonly kind: "http" | "timeout" | "rate_limited" | "auth" | "parse" | "network",
    readonly retryAfterSec?: number,
  ) {
    super(message);
  }
}
