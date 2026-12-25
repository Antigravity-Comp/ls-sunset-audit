import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scanProject, formatTerminalReport, formatMarkdownReport, redactLine } from '../src/index.mjs';
import { runCli } from '../bin/ls-sunset-audit.mjs';

test('ls-sunset-audit scans multi-language project offline, detects breaking gaps, and never leaks secrets', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ls-audit-test-'));

  try {
    // 1. package.json
    fs.writeFileSync(
      path.join(tmpDir, 'package.json'),
      JSON.stringify({
        name: 'my-saas',
        dependencies: {
          '@lemonsqueezy/lemonsqueezy.js': '^4.0.0',
          next: '15.1.0'
        }
      }),
      'utf8'
    );

    // 2. .env with sensitive secret that MUST NEVER appear in any output
    const TOP_SECRET_KEY = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.SUPERSECRET999888.SIGNATURE777';
    const TOP_SECRET_WH = 'whsec_SUPER_SENSITIVE_WEBHOOK_SECRET_DO_NOT_LEAK_12345';
    fs.writeFileSync(
      path.join(tmpDir, '.env'),
      `LEMONSQUEEZY_API_KEY=${TOP_SECRET_KEY}\nLEMONSQUEEZY_WEBHOOK_SECRET=${TOP_SECRET_WH}\nDATABASE_URL=postgres://admin:pass@localhost/db\n`,
      'utf8'
    );

    // 3. Next.js webhook handler (missing subscription_migrated guard + uses license_key_created)
    fs.mkdirSync(path.join(tmpDir, 'app/api/webhooks/ls'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpDir, 'app/api/webhooks/ls/route.ts'),
      `import crypto from 'node:crypto';
export async function POST(req: Request) {
  const raw = await req.text();
  const sig = req.headers.get('X-Signature') || '';
  const eventName = req.headers.get('X-Event-Name');
  const secret = process.env.LEMONSQUEEZY_WEBHOOK_SECRET!;
  const digest = crypto.createHmac('sha256', secret).update(raw).digest('hex');
  const payload = JSON.parse(raw);
  const userId = payload.meta.custom_data?.user_id;
  const variantId = payload.data.attributes.variant_id;
  if (payload.meta.event_name === 'order_created') {
    return new Response('ok');
  }
  if (payload.meta.event_name === 'subscription_updated' || payload.meta.event_name === 'subscription_payment_success') {
    if (payload.data.attributes.status === 'expired') {
      // Dangerous if subscription_migrated fires!
    }
  }
  if (payload.meta.event_name === 'license_key_created') {
    console.log('license provisioned');
  }
}
`,
      'utf8'
    );

    // 4. Python desktop backend validating licenses & files
    fs.mkdirSync(path.join(tmpDir, 'services'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpDir, 'services/licensing.py'),
      `import requests
def verify_key(key: str):
    return requests.post("https://api.lemonsqueezy.com/v1/licenses/validate", json={"license_key": key})

def list_files():
    return requests.get("https://api.lemonsqueezy.com/v1/files")
`,
      'utf8'
    );

    // 5. Frontend checkout overlay
    fs.writeFileSync(
      path.join(tmpDir, 'app/pricing.tsx'),
      `export function Pricing() {
  return <a href="https://myshop.lemonsqueezy.com/checkout/buy/abc-123?checkout[custom][user_id]=42" className="lemonsqueezy-button">Buy</a>;
}
<script src="https://assets.lemonsqueezy.com/lemon.js" defer></script>
`,
      'utf8'
    );

    // 6. Go, PHP, and Ruby handlers to verify all 5 supported ecosystems
    fs.writeFileSync(
      path.join(tmpDir, 'services/webhook.go'),
      `package services
import "net/http"
func HandleLS(r *http.Request) {
  sig := r.Header.Get("X-Signature")
  _ = sig // order_refunded
}
`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(tmpDir, 'services/webhook.php'),
      `<?php
$sig = $_SERVER['HTTP_X_SIGNATURE'] ?? '';
// laravel-lemonsqueezy subscription_cancelled
`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(tmpDir, 'services/billing.rb'),
      `gem "lemonsqueezy"
# api.lemonsqueezy.com/v1/subscriptions
`,
      'utf8'
    );

    const report = scanProject(tmpDir);

    assert.equal(report.complexityTier, 'CRITICAL');
    assert.ok(report.score >= 70, `Expected score >= 70, got ${report.score}`);
    assert.equal(report.summary.hasLicensing, true);
    assert.equal(report.summary.hasDigitalGoods, true);
    assert.equal(report.summary.hasWebhookHmac, true);
    assert.equal(report.summary.hasSubscriptionEvents, true);
    assert.equal(report.summary.hasMigratedGuard, false);
    assert.ok(report.languagesDetected.includes('JavaScript/TypeScript'));
    assert.ok(report.languagesDetected.includes('Python'));
    assert.ok(report.languagesDetected.includes('Go'));
    assert.ok(report.languagesDetected.includes('PHP'));
    assert.ok(report.languagesDetected.includes('Ruby'));

    // Check breaking gaps
    const gapIds = report.breakingGaps.map((g) => g.id);
    assert.ok(gapIds.includes('stripe-no-license-keys'));
    assert.ok(gapIds.includes('stripe-no-files-affiliates'));
    assert.ok(gapIds.includes('subscription-migrated-expired-trap'));
    assert.ok(gapIds.includes('webhook-signature-and-schema-mismatch'));

    // Verify terminal & markdown outputs contain links and ZERO leaked secrets
    const term = formatTerminalReport(report, { color: false });
    const mdPath = path.join(tmpDir, 'LS_MIGRATION_REPORT.md');
    const logs = [];
    const exitCode = runCli([tmpDir, '--no-color', '--markdown', mdPath], {
      log: (msg) => logs.push(msg),
      error: (msg) => logs.push(msg)
    });
    assert.equal(exitCode, 0);
    assert.ok(fs.existsSync(mdPath));
    const md = fs.readFileSync(mdPath, 'utf8');
    const jsonStr = JSON.stringify(report);

    for (const output of [term, md, jsonStr, logs.join('\n')]) {
      assert.ok(!output.includes(TOP_SECRET_KEY), 'API key leaked in output!');
      assert.ok(!output.includes(TOP_SECRET_WH), 'Webhook secret leaked in output!');
      assert.ok(!output.includes('postgres://admin:pass'), 'Unrelated DB secret leaked in output!');
    }

    assert.ok(term.includes('$29'));
    assert.ok(term.includes('$99'));
    assert.ok(md.includes('Stripe Managed Payments Lacks Native License Keys'));
    assert.ok(md.includes('Zero-Rewrite Lemon Squeezy Migration Kit'));
    assert.ok(md.includes('Team & Multi-Store Automated Suite'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('redactLine strips inline tokens and secret assignments cleanly', () => {
  const raw = `const secret = "whsec_abcdef1234567890"; const stripe = 'sk_live_9876543210abcdef';`;
  const clean = redactLine(raw);
  assert.ok(!clean.includes('whsec_abcdef1234567890'));
  assert.ok(!clean.includes('sk_live_9876543210abcdef'));
  assert.ok(clean.includes('[REDACTED'));
});
