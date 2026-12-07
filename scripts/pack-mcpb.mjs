// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.
//
// Packs the Claude desktop extension (dist/ip-intel.mcpb) from the bundled server.
// Run `npm run build` first. Requires network access for `npx @anthropic-ai/mcpb`.

import { cpSync, mkdirSync, rmSync } from "node:fs";
import { execFileSync } from "node:child_process";

const stage = "build/mcpb";
rmSync(stage, { recursive: true, force: true });
mkdirSync(`${stage}/server`, { recursive: true });
cpSync("desktop/manifest.json", `${stage}/manifest.json`);
cpSync("plugin/server/ip-intel.mjs", `${stage}/server/ip-intel.mjs`);
for (const f of ["LICENSE", "NOTICE", "README.md", "PRIVACY.md"]) cpSync(f, `${stage}/${f}`);
cpSync("plugin/.claude-plugin/icon.png", `${stage}/icon.png`);
mkdirSync("dist", { recursive: true });
const npx = process.platform === "win32" ? "npx.cmd" : "npx";
execFileSync(npx, ["-y", "@anthropic-ai/mcpb@2.1.2", "validate", `${stage}/manifest.json`], { stdio: "inherit" });
execFileSync(npx, ["-y", "@anthropic-ai/mcpb@2.1.2", "pack", stage, "dist/ip-intel.mcpb"], { stdio: "inherit" });
