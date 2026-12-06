// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.

import { execFile } from "node:child_process";
import { platform } from "node:os";

/**
 * Secret references let users keep API keys out of every config file.
 *   op://Vault/Item/field        resolved with the 1Password CLI (`op read`), which can prompt for Touch ID
 *   keychain:service[/account]   resolved from the macOS Keychain with `security find-generic-password`
 * Anything else is treated as a literal key.
 *
 * Commands run with execFile (no shell), with the reference passed as a single argument.
 */

const OP_REF = /^op:\/\/[^\r\n\0"'`$\\]+$/; // spaces allowed: item names often have them
const KEYCHAIN_REF = /^keychain:([A-Za-z0-9._ -]{1,128})(?:\/([A-Za-z0-9._@+ -]{1,128}))?$/;

export type SecretKind = "literal" | "1password" | "keychain";

export function secretKind(value: string): SecretKind {
  if (value.startsWith("op://")) return "1password";
  if (value.startsWith("keychain:")) return "keychain";
  return "literal";
}

export class SecretError extends Error {}

function run(cmd: string, args: string[], timeoutMs: number): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { timeout: timeoutMs, maxBuffer: 64 * 1024 }, (err, stdout, stderr) => {
      if (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code === "ENOENT") return reject(new SecretError(`'${cmd}' is not installed or not on PATH.`));
        if ((err as { killed?: boolean }).killed) return reject(new SecretError(`'${cmd}' timed out.`));
        // stderr from op/security never contains the secret, but keep it short.
        const msg = String(stderr || err.message).split("\n")[0].slice(0, 200);
        return reject(new SecretError(`'${cmd}' failed: ${msg}`));
      }
      resolve(stdout.replace(/\r?\n$/, ""));
    });
  });
}

export async function resolveSecret(value: string): Promise<string> {
  const kind = secretKind(value);
  if (kind === "literal") return value;

  if (kind === "1password") {
    if (!OP_REF.test(value)) throw new SecretError("Malformed 1Password reference.");
    // Allow time for a Touch ID or password prompt.
    const out = await run("op", ["read", "--no-newline", value], 120_000);
    if (!out) throw new SecretError("1Password returned an empty value.");
    return out;
  }

  const m = value.match(KEYCHAIN_REF);
  if (!m) throw new SecretError("Malformed Keychain reference. Use keychain:service or keychain:service/account.");
  if (platform() !== "darwin") throw new SecretError("Keychain references only work on macOS.");
  const args = ["find-generic-password", "-s", m[1]];
  if (m[2]) args.push("-a", m[2]);
  args.push("-w");
  const out = await run("security", args, 60_000);
  if (!out) throw new SecretError("Keychain returned an empty value.");
  return out;
}
