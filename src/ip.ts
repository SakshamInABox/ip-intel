// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

import { isIP } from "node:net";
import type { ParsedIp } from "./types.js";

/** Convert an IP string to a BigInt. Assumes the string already passed isIP(). */
export function ipToBigInt(ip: string): bigint {
  if (isIP(ip) === 4) {
    return ip.split(".").reduce((acc, o) => (acc << 8n) + BigInt(Number(o)), 0n);
  }
  return expandV6(ip)
    .split(":")
    .reduce((acc, h) => (acc << 16n) + BigInt(parseInt(h, 16)), 0n);
}

/** Expand an IPv6 address to 8 groups of 4 hex digits. Handles embedded IPv4. */
export function expandV6(ip: string): string {
  let addr = ip.toLowerCase().split("%")[0];
  const v4 = addr.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    const n = v4[1].split(".").map(Number);
    addr =
      addr.slice(0, -v4[1].length) +
      ((n[0] << 8) | n[1]).toString(16) +
      ":" +
      ((n[2] << 8) | n[3]).toString(16);
  }
  const [head, tail] = addr.split("::");
  const h = head ? head.split(":") : [];
  const t = tail !== undefined && tail !== "" ? tail.split(":") : [];
  const fill = addr.includes("::") ? Array(8 - h.length - t.length).fill("0") : [];
  return [...h, ...fill, ...t].map((g) => g.padStart(4, "0")).join(":");
}

export interface Cidr {
  version: 4 | 6;
  start: bigint;
  end: bigint;
}

export function parseCidr(cidr: string): Cidr | undefined {
  const [addr, lenStr] = cidr.trim().split("/");
  const version = isIP(addr);
  if (!version) return undefined;
  const bits = version === 4 ? 32 : 128;
  const len = lenStr === undefined ? bits : Number(lenStr);
  if (!Number.isInteger(len) || len < 0 || len > bits) return undefined;
  const host = BigInt(bits - len);
  const base = (ipToBigInt(addr) >> host) << host;
  return { version: version as 4 | 6, start: base, end: base + (1n << host) - 1n };
}

/** Sorted, merged interval set for fast membership tests over large range lists. */
export class RangeSet {
  private v4: Array<[bigint, bigint]> = [];
  private v6: Array<[bigint, bigint]> = [];

  static from(cidrs: Iterable<string>): RangeSet {
    const set = new RangeSet();
    for (const line of cidrs) {
      const c = parseCidr(line);
      if (c) (c.version === 4 ? set.v4 : set.v6).push([c.start, c.end]);
    }
    set.v4 = merge(set.v4);
    set.v6 = merge(set.v6);
    return set;
  }

  get size(): number {
    return this.v4.length + this.v6.length;
  }

  has(ip: ParsedIp): boolean {
    const list = ip.version === 4 ? this.v4 : this.v6;
    const n = ipToBigInt(ip.ip);
    let lo = 0;
    let hi = list.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      const [s, e] = list[mid];
      if (n < s) hi = mid - 1;
      else if (n > e) lo = mid + 1;
      else return true;
    }
    return false;
  }
}

function merge(list: Array<[bigint, bigint]>): Array<[bigint, bigint]> {
  list.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const out: Array<[bigint, bigint]> = [];
  for (const r of list) {
    const last = out[out.length - 1];
    if (last && r[0] <= last[1] + 1n) {
      if (r[1] > last[1]) last[1] = r[1];
    } else out.push([r[0], r[1]]);
  }
  return out;
}

export type ParseResult =
  | { ok: true; ip: ParsedIp; input: string }
  | { ok: false; input: string; error: string };

/**
 * Accepts plain, bracketed and defanged forms that turn up in threat intel:
 * "1.2.3[.]4", "1[.]2.3.4", "[2001:db8::1]", "2001:db8[:]:1", "1.2.3.4:443", " 1.2.3.4 ".
 */
export function parseIpInput(raw: string): ParseResult {
  const input = raw;
  let s = String(raw).trim();
  s = s.replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, ".").replace(/\[:\]/g, ":");
  // [v6]:port or [v6]
  const bracket = s.match(/^\[([0-9a-fA-F:.%]+)\](?::\d+)?$/);
  if (bracket) s = bracket[1];
  // v4:port
  const v4port = s.match(/^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/);
  if (v4port) s = v4port[1];
  s = s.replace(/%.*$/, ""); // drop IPv6 zone id
  const version = isIP(s);
  if (!version) return { ok: false, input, error: "Not a valid IPv4 or IPv6 address." };
  if (version === 4) {
    // Reject leading zeros, which some tools read as octal.
    if (s.split(".").some((o) => o.length > 1 && o.startsWith("0"))) {
      return { ok: false, input, error: "IPv4 octets with leading zeros are ambiguous." };
    }
    return { ok: true, input, ip: { ip: s, version: 4 } };
  }
  const full = expandV6(s);
  // IPv4-mapped (::ffff:a.b.c.d): assess the embedded IPv4 address.
  if (full.startsWith("0000:0000:0000:0000:0000:ffff:")) {
    const g = full.split(":");
    const a = parseInt(g[6], 16);
    const b = parseInt(g[7], 16);
    const v4 = [a >> 8, a & 255, b >> 8, b & 255].join(".");
    return { ok: true, input, ip: { ip: v4, version: 4 } };
  }
  return { ok: true, input, ip: { ip: compressV6(full), version: 6 } };
}

function compressV6(full: string): string {
  const groups = full.split(":").map((g) => g.replace(/^0+(?=.)/, ""));
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== "0") {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === "0") j++;
    if (j - i > bestLen && j - i > 1) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }
  if (bestStart < 0) return groups.join(":");
  const left = groups.slice(0, bestStart).join(":");
  const right = groups.slice(bestStart + bestLen).join(":");
  return `${left}::${right}`;
}

/** Special-purpose ranges (IANA registries, RFC 6890 and successors). Never sent anywhere. */
const SPECIAL: Array<[string, string]> = [
  ["0.0.0.0/8", "\"this network\" (RFC 791)"],
  ["10.0.0.0/8", "private (RFC 1918)"],
  ["100.64.0.0/10", "carrier-grade NAT shared space (RFC 6598)"],
  ["127.0.0.0/8", "loopback (RFC 1122)"],
  ["169.254.0.0/16", "link-local (RFC 3927)"],
  ["172.16.0.0/12", "private (RFC 1918)"],
  ["192.0.0.0/24", "IETF protocol assignments (RFC 6890)"],
  ["192.0.2.0/24", "documentation TEST-NET-1 (RFC 5737)"],
  ["192.88.99.0/24", "deprecated 6to4 relay anycast (RFC 7526)"],
  ["192.168.0.0/16", "private (RFC 1918)"],
  ["198.18.0.0/15", "benchmarking (RFC 2544)"],
  ["198.51.100.0/24", "documentation TEST-NET-2 (RFC 5737)"],
  ["203.0.113.0/24", "documentation TEST-NET-3 (RFC 5737)"],
  ["224.0.0.0/4", "multicast (RFC 5771)"],
  ["240.0.0.0/4", "reserved for future use (RFC 1112)"],
  ["255.255.255.255/32", "limited broadcast (RFC 919)"],
  ["::/128", "unspecified (RFC 4291)"],
  ["::1/128", "loopback (RFC 4291)"],
  ["64:ff9b:1::/48", "local-use NAT64 (RFC 8215)"],
  ["100::/64", "discard-only (RFC 6666)"],
  ["2001::/23", "IETF protocol assignments (RFC 2928)"],
  ["2001:db8::/32", "documentation (RFC 3849)"],
  ["3fff::/20", "documentation (RFC 9637)"],
  ["5f00::/16", "SRv6 SIDs (RFC 9602)"],
  ["fc00::/7", "unique local (RFC 4193)"],
  ["fe80::/10", "link-local (RFC 4291)"],
  ["ff00::/8", "multicast (RFC 4291)"],
];

const SPECIAL_PARSED = SPECIAL.map(([c, label]) => ({ cidr: c, label, range: parseCidr(c)! }));
const GLOBAL_UNICAST_V6 = parseCidr("2000::/3")!;

export interface SpecialMatch {
  cidr: string;
  label: string;
}

/** Returns the special-purpose range an address falls in, or undefined if it is public. */
export function specialPurpose(ip: ParsedIp): SpecialMatch | undefined {
  const n = ipToBigInt(ip.ip);
  for (const s of SPECIAL_PARSED) {
    if (s.range.version === ip.version && n >= s.range.start && n <= s.range.end) {
      return { cidr: s.cidr, label: s.label };
    }
  }
  if (ip.version === 6 && (n < GLOBAL_UNICAST_V6.start || n > GLOBAL_UNICAST_V6.end)) {
    return { cidr: "outside 2000::/3", label: "not global unicast (reserved or unallocated)" };
  }
  return undefined;
}
