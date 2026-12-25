# `ls-sunset-audit`

**100% offline codebase scanner for the March 31, 2027 Lemon Squeezy shutdown.**

[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](./LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](./package.json)
[![Live Analyzer](https://img.shields.io/badge/Web_Tool-Webhook_Compatibility_Checker-amber.svg)](https://migrate.d2cnext.com/#analyzer)

Lemon Squeezy closed new merchant sign-ups on **November 16, 2026** and permanently shuts down payment processing and subscription renewals on **March 31, 2027**. `ls-sunset-audit` scans your local repository in under a second — **with zero network calls and strict `.env` secret redaction** — to inventory every SDK call, REST endpoint, `X-Signature` webhook check, license-key dependency, and breaking gap between **Polar.sh** and **Stripe Managed Payments**.

---

## Run Immediately (`0` Install, `0` Dependencies)

```bash
# Scan your repo right now via GitHub npx (or npm once published)
npx github:Antigravity-Comp/ls-sunset-audit ./your-app

# Generate a full Markdown migration report for your team / PR
npx github:Antigravity-Comp/ls-sunset-audit ./your-app --markdown LS_MIGRATION_REPORT.md

# Machine-readable JSON output for CI
npx github:Antigravity-Comp/ls-sunset-audit ./your-app --json
```

Prefer testing a single webhook route in your browser? Try the **[100% Client-Side Webhook Compatibility Checker & Engineering Guide](https://migrate.d2cnext.com/)**.

---

## Critical Breaking Gaps It Catches (JS/TS, Python, Go, PHP, Ruby)

| Capability | Polar.sh (MoR) | Stripe Managed Payments (MoR) | Caught by `ls-sunset-audit`? |
| :--- | :--- | :--- | :---: |
| **Native Software License Keys (`/v1/licenses/validate`)** | **Built-in** (`benefit_grant` + `/license-keys/validate`) | **NONE — Hard Blocker** | Yes (`CRITICAL`) |
| **Hosted Digital File Delivery (`/v1/files`)** | **Built-in** | **Missing** | Yes (`HIGH`) |
| **`subscription_migrated` `status="expired"` Trap** | Handled cleanly | **Revokes active users** if unguarded | Yes (`CRITICAL`) |
| **Legacy `X-Signature` + JSON:API `data.attributes`** | Standard Webhooks (`webhook-signature: v1,<b64>`) | `Stripe-Signature: t=<ts>,v1=<hex>` | Yes (`HIGH`) |

---

## Skip the Billing Rewrite (100% Automated Digital Tooling)

- **[Zero-Rewrite Lemon Squeezy Migration Kit ($29 one-time)](https://migrate.d2cnext.com/#kit)** — Drop-in Polar.sh & Stripe -> Lemon Squeezy `X-Signature` webhook compatibility bridge (Next.js App Router, Express, Hono/Cloudflare Workers, Python FastAPI) + automated catalog & active license-key migrator CLI (`variant-map.json`).
- **[Team & Multi-Store Automated Suite ($99 one-time)](https://migrate.d2cnext.com/#team-suite)** — Multi-store batch catalog/license migrator CLI, CI/CD webhook parity regression harness (GitHub Actions), Slack/Discord cutover alert forwarder, and 10-seat team license.
- **Support & Issue Tracker:** [GitHub Issues](https://github.com/Antigravity-Comp/ls-sunset-audit/issues)

---

## Zero-Exfiltration Privacy Guarantee

- **Zero runtime npm dependencies** (pure Node.js built-ins: `node:fs`, `node:path`).
- **Zero outbound HTTP requests** (`fetch`, `node:http`, and `node:https` are never imported by the scanner).
- **Strict secret redaction**: `.env` values, `whsec_*`, `sk_live_*`, and JWTs are stripped on read (`[REDACTED]`).

## License

[MIT](./LICENSE)
