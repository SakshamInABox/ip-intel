// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

/** Small, defensive accessors for untrusted provider JSON. */

export type Obj = Record<string, unknown>;

export function obj(v: unknown): Obj {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : {};
}

export function arr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

export function str(v: unknown, max = 300): string | undefined {
  if (typeof v === "string") {
    // Provider text is untrusted: drop control characters and collapse whitespace so it
    // can't smuggle line breaks or terminal escapes into Claude's context.
    const t = v.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").replace(/\s+/g, " ").trim();
    return t ? t.slice(0, max) : undefined;
  }
  if (typeof v === "number" && Number.isFinite(v)) return String(v);
  return undefined;
}

export function num(v: unknown): number | undefined {
  const n = typeof v === "string" ? Number(v) : v;
  return typeof n === "number" && Number.isFinite(n) ? n : undefined;
}

export function strs(v: unknown, limit = 25): string[] {
  const out: string[] = [];
  for (const x of arr(v)) {
    const s = str(x, 255);
    if (s && !out.includes(s)) out.push(s);
    if (out.length >= limit) break;
  }
  return out;
}

export function nums(v: unknown, limit = 100): number[] {
  const out: number[] = [];
  for (const x of arr(v)) {
    const n = num(x);
    if (n !== undefined && !out.includes(n)) out.push(n);
    if (out.length >= limit) break;
  }
  return out.sort((a, b) => a - b);
}

/** Parse "AS15169" or "AS15169 Google LLC" or 15169. */
export function parseAsn(v: unknown): number | undefined {
  if (typeof v === "number") return v;
  const m = typeof v === "string" ? v.match(/^\s*(?:AS)?(\d+)/i) : null;
  return m ? Number(m[1]) : undefined;
}

/** Drop undefined fields and empty arrays so compact output stays small. */
export function prune<T extends object>(o: T): T {
  const out = {} as T;
  for (const [k, v] of Object.entries(o)) {
    if (v === undefined || v === null || v === "") continue;
    if (Array.isArray(v) && v.length === 0) continue;
    (out as Obj)[k] = v;
  }
  return out;
}
