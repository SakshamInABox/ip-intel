// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

import { mkdirSync, readFileSync, statSync, writeFileSync, renameSync } from "node:fs";
import { join } from "node:path";
import { fetchText } from "./http.js";
import { RangeSet } from "./ip.js";

/**
 * Public range lists cached on disk. Downloading a list never reveals which IP is
 * being investigated, so these sources are "local" exposure. Only the lists are
 * written to disk, never the IPs that were looked up.
 */
export interface ListSpec {
  id: string;
  urls: string[];
  maxAgeMs: number;
}

interface Loaded {
  set: RangeSet;
  fetchedAt: number;
  stale: boolean;
}

export class ListCache {
  private mem = new Map<string, Loaded>();
  private inflight = new Map<string, Promise<Loaded>>();

  constructor(private dir: string, private timeoutMs: number) {}

  private path(id: string): string {
    return join(this.dir, "lists", `${id}.txt`);
  }

  async get(spec: ListSpec): Promise<Loaded> {
    const now = Date.now();
    const m = this.mem.get(spec.id);
    if (m && now - m.fetchedAt < spec.maxAgeMs) return m;
    const existing = this.inflight.get(spec.id);
    if (existing) return existing;
    const p = this.load(spec).finally(() => this.inflight.delete(spec.id));
    this.inflight.set(spec.id, p);
    return p;
  }

  private async load(spec: ListSpec): Promise<Loaded> {
    const file = this.path(spec.id);
    let diskAge = Infinity;
    try {
      diskAge = Date.now() - statSync(file).mtimeMs;
    } catch {
      /* not cached yet */
    }
    if (diskAge < spec.maxAgeMs) {
      return this.remember(spec.id, readFileSync(file, "utf8"), Date.now() - diskAge, false);
    }
    try {
      const parts = await Promise.all(spec.urls.map((u) => fetchText(u, Math.max(this.timeoutMs, 30_000))));
      const text = parts.join("\n");
      mkdirSync(join(this.dir, "lists"), { recursive: true, mode: 0o700 });
      writeFileSync(`${file}.tmp`, text, { mode: 0o600 });
      renameSync(`${file}.tmp`, file);
      return this.remember(spec.id, text, Date.now(), false);
    } catch (e) {
      if (diskAge !== Infinity) {
        // Fall back to the stale copy rather than failing.
        return this.remember(spec.id, readFileSync(file, "utf8"), Date.now() - diskAge, true);
      }
      throw e;
    }
  }

  private remember(id: string, text: string, fetchedAt: number, stale: boolean): Loaded {
    const lines = text.split(/\r?\n/).map((l) => l.replace(/#.*$/, "").trim()).filter(Boolean);
    const loaded = { set: RangeSet.from(lines), fetchedAt, stale };
    this.mem.set(id, loaded);
    return loaded;
  }

  age(id: string): { fetchedAt?: string; entries?: number } {
    const m = this.mem.get(id);
    if (m) return { fetchedAt: new Date(m.fetchedAt).toISOString(), entries: m.set.size };
    try {
      return { fetchedAt: new Date(statSync(this.path(id)).mtimeMs).toISOString() };
    } catch {
      return {};
    }
  }
}
