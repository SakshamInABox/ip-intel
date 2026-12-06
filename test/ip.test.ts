// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

import { test } from "node:test";
import assert from "node:assert/strict";
import { parseIpInput, RangeSet, specialPurpose } from "../src/ip.js";

const parse = (s: string) => {
  const r = parseIpInput(s);
  assert.ok(r.ok, `${s} should parse`);
  return r.ip;
};

test("refangs and strips ports and brackets", () => {
  assert.equal(parse("1.2.3[.]4").ip, "1.2.3.4");
  assert.equal(parse("1[.]2[.]3[.]4").ip, "1.2.3.4");
  assert.equal(parse("8.8.8.8:443").ip, "8.8.8.8");
  assert.equal(parse(" [2001:4860:4860::8888]:53 ").ip, "2001:4860:4860::8888");
  assert.equal(parse("2001:4860:4860[:]:8888").ip, "2001:4860:4860::8888");
});

test("unwraps IPv4-mapped IPv6", () => {
  const ip = parse("::ffff:10.1.2.3");
  assert.equal(ip.version, 4);
  assert.equal(ip.ip, "10.1.2.3");
  assert.ok(specialPurpose(ip), "mapped private address must still be caught");
});

test("rejects junk and ambiguous octal", () => {
  assert.equal(parseIpInput("not-an-ip").ok, false);
  assert.equal(parseIpInput("010.1.1.1").ok, false);
  assert.equal(parseIpInput("1.2.3.256").ok, false);
});

test("special-purpose ranges are never public", () => {
  for (const s of ["10.0.0.1", "172.31.255.255", "192.168.0.1", "127.0.0.1", "100.64.0.1", "169.254.1.1",
    "192.0.2.10", "198.51.100.1", "203.0.113.9", "224.0.0.1", "240.0.0.1", "255.255.255.255", "0.1.2.3",
    "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1", "2001:db8::1", "3fff::1", "64:ff9b::1.2.3.4"]) {
    assert.ok(specialPurpose(parse(s)), `${s} should be special-purpose`);
  }
  for (const s of ["8.8.8.8", "1.1.1.1", "172.32.0.1", "100.128.0.1", "2001:4860:4860::8888", "2606:4700::1111"]) {
    assert.equal(specialPurpose(parse(s)), undefined, `${s} should be public`);
  }
});

test("RangeSet membership with merged ranges", () => {
  const set = RangeSet.from(["185.220.100.0/22", "185.220.101.0/24", "# comment", "2a0b:f4c0::/32", "garbage"]);
  assert.ok(set.has(parse("185.220.101.5")));
  assert.ok(set.has(parse("185.220.103.255")));
  assert.ok(!set.has(parse("185.220.104.0")));
  assert.ok(set.has(parse("2a0b:f4c0:1::1")));
  assert.ok(!set.has(parse("2a0b:f4c1::1")));
  assert.equal(set.size, 2);
});
