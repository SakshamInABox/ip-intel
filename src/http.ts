// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

import { ProviderError, type FetchInit, type HttpResult } from "./types.js";

export const VERSION = "0.1.1";
export const USER_AGENT = `ip-intel/${VERSION} (+https://github.com/sakshaminabox/ip-intel)`;

/** Largest response body accepted. Provider JSON is a few KB; range lists are a few MB. */
const MAX_JSON_BYTES = 2 * 1024 * 1024;
const MAX_LIST_BYTES = 32 * 1024 * 1024;

/** Read a response body as text, stopping if it grows past maxBytes. */
async function readCapped(res: Response, maxBytes: number): Promise<string> {
  const declared = Number(res.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    await res.body?.cancel();
    throw new ProviderError("Response too large.", "parse");
  }
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new ProviderError("Response too large.", "parse");
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/**
 * GET a URL and parse JSON. Error messages never include the URL, because some
 * providers (Shodan, IPinfo) take the API key as a query parameter.
 */
export async function fetchJson(url: string, init: FetchInit, defaultTimeoutMs: number): Promise<HttpResult> {
  let res: Response;
  try {
    res = await fetch(url, {
      method: "GET",
      redirect: "follow",
      headers: { "User-Agent": USER_AGENT, Accept: "application/json, application/rdap+json;q=0.9", ...init.headers },
      signal: AbortSignal.timeout(init.timeoutMs ?? defaultTimeoutMs),
    });
  } catch (e) {
    const name = (e as Error)?.name;
    if (name === "TimeoutError" || name === "AbortError") throw new ProviderError("Request timed out.", "timeout");
    throw new ProviderError(`Network error: ${(e as Error)?.cause ? String((e as { cause: { code?: string } }).cause.code ?? "") : ""}`.trim(), "network");
  }
  const retryAfter = Number(res.headers.get("retry-after"));
  const text = await readCapped(res, MAX_JSON_BYTES);
  let body: unknown = text;
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      body = text.slice(0, 500);
    }
  }
  return { status: res.status, body, retryAfterSec: Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : undefined };
}

export async function fetchText(url: string, timeoutMs: number): Promise<string> {
  const res = await fetch(url, { headers: { "User-Agent": USER_AGENT }, signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return readCapped(res, MAX_LIST_BYTES);
}

/** Map common HTTP failures to ProviderError. Returns normally for 2xx and 404. */
export function checkStatus(r: HttpResult, provider: string): void {
  if (r.status >= 200 && r.status < 300) return;
  if (r.status === 404) return;
  if (r.status === 429) throw new ProviderError(`${provider} rate limit reached.`, "rate_limited", r.retryAfterSec);
  if (r.status === 401 || r.status === 403) throw new ProviderError(`${provider} rejected the API key or plan (HTTP ${r.status}).`, "auth");
  throw new ProviderError(`${provider} returned HTTP ${r.status}.`, "http");
}
