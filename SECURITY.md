# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/sakshaminabox/ip-intel/security/advisories/new),
not through a public issue. Include steps to reproduce and the impact. You should get an
acknowledgement within a week.

## In scope

- An API key leaking into tool output, logs, error messages or disk
- A private or special-purpose address being sent to any source
- A source running despite local lookups only, a switched-off source, or live reverse DNS being off
- Provider responses that can make the server misbehave (crash, hang, write files) or that
  are passed through in a way that steers Claude
- Command injection through secret references (`op://`, `keychain:`)

## Design notes for reviewers

- Secret references run through `execFile` with fixed arguments (no shell), and they are
  checked against strict patterns first.
- Inputs are validated with `net.isIP` before any network call. IP strings are the only
  user-controlled part of a provider URL.
- `test/no-key-leak.test.ts` gives every keyed source a canary key and runs it through network
  errors, timeouts, rate limits and error responses that echo the request back. It fails if a key,
  raw, URL-encoded or base64, reaches tool output, stdout/stderr or the data directory.
- Commits are scanned for secrets with gitleaks (`.gitleaks.toml`): locally by `.githooks/pre-commit`,
  which `npm install` turns on, and in CI over the full history on every push, every pull request and weekly.
- `plugin/server/ip-intel.mjs` is generated from `src/` by `npm run build`. CI rebuilds it and
  fails if it, or anything else in `plugin/`, differs from the committed copy.
