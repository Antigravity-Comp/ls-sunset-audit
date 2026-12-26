(function () {
  'use strict';

  const PRESETS = {
    nextjs: `// app/api/webhooks/lemonsqueezy/route.ts (Next.js App Router)
import crypto from 'node:crypto';

export async function POST(req: Request) {
  const rawBody = await req.text();
  const signature = req.headers.get('X-Signature') || '';
  const hmac = crypto.createHmac('sha256', process.env.LEMONSQUEEZY_WEBHOOK_SECRET!).update(rawBody).digest('hex');

  if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(hmac))) {
    return new Response('Invalid signature', { status: 401 });
  }

  const payload = JSON.parse(rawBody);
  const eventName = payload.meta.event_name;
  const userId = payload.meta.custom_data?.user_id;
  const variantId = payload.data.attributes.variant_id ?? payload.data.attributes.first_order_item?.variant_id;

  if (eventName === 'order_created' || eventName === 'subscription_created') {
    await grantProAccess(userId, variantId, payload.data.attributes.renews_at);
  } else if (eventName === 'subscription_updated' || eventName === 'subscription_expired') {
    if (payload.data.attributes.status === 'expired' || payload.data.attributes.status === 'cancelled') {
      await revokeProAccess(userId);
    }
  } else if (eventName === 'subscription_payment_success') {
    await recordInvoice(payload.data.id, payload.data.attributes.total);
  }

  return Response.json({ received: true });
}`,
    licensing: `// Desktop / Plugin Backend with License Keys + File Downloads
import crypto from 'node:crypto';
import express from 'express';

app.post('/webhooks/lemonsqueezy', express.raw({ type: 'application/json' }), async (req, res) => {
  const sig = req.headers['x-signature'];
  const digest = crypto.createHmac('sha256', process.env.LEMONSQUEEZY_WEBHOOK_SECRET).update(req.body).digest('hex');
  if (sig !== digest) return res.status(401).send('Unauthorized');

  const { meta, data } = JSON.parse(req.body.toString('utf8'));
  if (meta.event_name === 'license_key_created') {
    await saveCustomerKey(meta.custom_data.account_id, data.attributes.key, data.attributes.activation_limit);
  }
  res.json({ ok: true });
});

export async function verifyDesktopLicense(licenseKey, instanceName) {
  const res = await fetch('https://api.lemonsqueezy.com/v1/licenses/activate', {
    method: 'POST',
    body: JSON.stringify({ license_key: licenseKey, instance_name: instanceName })
  });
  return res.json();
}`,
    fastapi: `# FastAPI Webhook Route (Python)
import hashlib, hmac, os
from fastapi import APIRouter, HTTPException, Request

router = APIRouter()

@router.post("/webhooks/lemonsqueezy")
async def ls_webhook(request: Request):
    raw = await request.body()
    sig = request.headers.get("X-Signature", "")
    expected = hmac.new(os.environ["LEMONSQUEEZY_WEBHOOK_SECRET"].encode(), raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        raise HTTPException(status_code=401, detail="Invalid X-Signature")

    payload = await request.json()
    event = payload["meta"]["event_name"]
    user_id = payload["meta"]["custom_data"]["user_id"]
    if event in ("subscription_created", "subscription_payment_success"):
        await activate_org(user_id, payload["data"]["attributes"]["variant_id"])
    elif event == "order_refunded":
        await disable_org(user_id)
    return {"ok": True}`
  };

  function updateCountdown(deadlineIso) {
    const el = document.getElementById('days-remaining');
    if (!el) return;
    const ms = Date.parse(deadlineIso || '2027-03-31T23:59:59Z') - Date.now();
    const days = Math.max(0, Math.ceil(ms / (1000 * 60 * 60 * 24)));
    el.textContent = String(days);
  }

  function detectFramework(code) {
    if (/fastapi|APIRouter|hmac\.compare_digest|def\s+\w+/i.test(code)) return 'fastapi';
    if (/express\.raw|req\.headers\[['"]x-signature['"]\]|app\.post\s*\(/i.test(code)) return 'express';
    if (/Hono|c\.req\.text|export\s+default\s*\{\s*async\s+fetch/i.test(code)) return 'hono';
    return 'nextjs';
  }

  function analyzeHandlerCode(code) {
    const hasXSignature = /x-signature/i.test(code);
    const hasCustomData = /custom_data/i.test(code);
    const hasDataAttributes = /data\.attributes|attributes\[/i.test(code);
    const hasLicenseKeys = /license_key_created|license_key_updated|\/v1\/licenses\/(?:activate|validate|deactivate)|validateLicense|activateLicense/i.test(code);
    const hasFilesOrAffiliates = /\/v1\/(?:files|affiliates)/i.test(code);
    const hasSubLifecycle = /subscription_(?:created|updated|cancelled|expired|payment_success|payment_failed)/i.test(code);
    const checksExpired = /status\s*===?\s*['"]expired['"]|subscription_expired/i.test(code);
    const hasMigratedGuard = /subscription_migrated/i.test(code);

    const events = [];
    const eventRegex = /\b(order_created|order_refunded|subscription_created|subscription_updated|subscription_cancelled|subscription_resumed|subscription_expired|subscription_payment_success|subscription_payment_failed|subscription_migrated|license_key_created|license_key_updated)\b/g;
    let m;
    while ((m = eventRegex.exec(code)) !== null) {
      if (!events.includes(m[1])) events.push(m[1]);
    }

    let polarScore = 98;
    let stripeScore = 88;
    let hours = 2;
    const findings = [];

    if (hasLicenseKeys) {
      stripeScore -= 55;
      hours += 6;
      findings.push({
        level: 'critical',
        title: 'Hard Stripe Managed Payments Blocker: Software License Keys Detected',
        body: 'Stripe Managed Payments has NO native license key generation, activation, or validation endpoints. Polar.sh supports License Key Benefits natively and maps benefit_grant.created -> license_key_created via our Bridge.'
      });
    }

    if (hasFilesOrAffiliates) {
      stripeScore -= 20;
      hours += 3;
      findings.push({
        level: 'critical',
        title: 'Digital File / Affiliate API Usage Detected',
        body: 'Stripe Managed Payments lacks hosted file delivery and native affiliate portals. Polar.sh includes native downloadable file benefits.'
      });
    }

    if (hasSubLifecycle && checksExpired && !hasMigratedGuard) {
      stripeScore -= 18;
      hours += 2;
      findings.push({
        level: 'critical',
        title: 'VULNERABLE to `subscription_migrated` status="expired" Customer Lockout Bug',
        body: 'Your handler revokes access on status === "expired" without guarding meta.event_name === "subscription_migrated". During LS -> Stripe migration, LS emits status="expired" for active migrated users! Our Bridge guards this automatically.'
      });
    }

    if (hasXSignature) {
      polarScore -= 4;
      stripeScore -= 10;
      hours += 2;
      findings.push({
        level: 'warn',
        title: 'Incompatible HMAC Verification (`X-Signature` raw hex SHA-256)',
        body: 'Polar sends Standard Webhooks (`webhook-signature: v1,<base64>`) and Stripe sends `Stripe-Signature: t=...,v1=<hex>`. Wrap this route with ls-migration-kit to verify Polar/Stripe and re-sign `X-Signature` with zero code edits.'
      });
    }

    if (hasCustomData || hasDataAttributes) {
      hours += 2;
      findings.push({
        level: 'warn',
        title: `JSON:API Schema Coupling (${events.length || 1} event type${events.length === 1 ? '' : 's'})`,
        body: 'Reads `meta.custom_data` and `data.attributes.*` (variant_id / first_order_item). Our Bridge translates Polar `data.metadata` & Stripe `session.metadata` + `variant-map.json` into this exact shape.'
      });
    }

    if (findings.length === 0) {
      findings.push({
        level: 'good',
        title: 'Minimal Lemon Squeezy Coupling',
        body: 'Paste a webhook route handler or run `npx ls-sunset-audit` locally across your full repository.'
      });
    }

    polarScore = Math.max(55, Math.min(99, polarScore));
    stripeScore = Math.max(15, Math.min(95, stripeScore));

    const fw = detectFramework(code);
    let snippet = '';
    if (fw === 'fastapi') {
      snippet = `from python.fastapi_bridge import create_fastapi_router\n\n# Drop-in FastAPI router: verifies Polar/Stripe & emits exact LS JSON:API\napp.include_router(create_fastapi_router(\n    on_event=handle_legacy_ls_payload,\n    polar_webhook_secret=os.environ["POLAR_WEBHOOK_SECRET"],\n    variant_map=variant_map,\n))`;
    } else if (fw === 'express') {
      snippet = `import { createExpressBridgeMiddleware } from 'ls-migration-kit/adapters/express';\n\n// Verifies Polar/Stripe, translates body, and re-signs X-Signature!\napp.post('/webhooks/lemonsqueezy',\n  createExpressBridgeMiddleware({ passthroughToNext: true, polarWebhookSecret, lemonSqueezyWebhookSecret, variantMap }),\n  existingLsController\n);`;
    } else {
      snippet = `import { wrapLegacyNextRoute } from 'ls-migration-kit/adapters/nextjs';\nimport variantMap from '@/variant-map.json';\nimport { POST as legacyPOST } from './legacy-ls-route';\n\n// Zero changes to legacyPOST — Polar & Stripe events arrive translated & re-signed!\nexport const POST = wrapLegacyNextRoute(legacyPOST, {\n  polarWebhookSecret: process.env.POLAR_WEBHOOK_SECRET,\n  stripeWebhookSecret: process.env.STRIPE_WEBHOOK_SECRET,\n  lemonSqueezyWebhookSecret: process.env.LEMONSQUEEZY_WEBHOOK_SECRET,\n  variantMap\n});`;
    }

    return { polarScore, stripeScore, hours, findings, snippet };
  }

  function renderAnalysis() {
    const input = document.getElementById('code-input');
    if (!input) return;
    const res = analyzeHandlerCode(input.value);

    const polarEl = document.getElementById('polar-score');
    const stripeEl = document.getElementById('stripe-score');
    const hoursEl = document.getElementById('rewrite-hours');
    const findingsEl = document.getElementById('findings-output');
    const previewEl = document.getElementById('bridge-preview');

    polarEl.textContent = `${res.polarScore}%`;
    polarEl.className = `score-value ${res.polarScore >= 85 ? 'text-green' : 'text-amber'}`;

    stripeEl.textContent = `${res.stripeScore}%`;
    stripeEl.className = `score-value ${res.stripeScore >= 75 ? 'text-green' : res.stripeScore >= 45 ? 'text-amber' : 'text-red'}`;

    hoursEl.textContent = `~${res.hours}h`;

    findingsEl.innerHTML = '';
    for (const item of res.findings) {
      const div = document.createElement('div');
      div.className = `finding-item ${item.level}`;
      const strong = document.createElement('strong');
      strong.textContent = item.title;
      const p = document.createElement('div');
      p.style.marginTop = '0.25rem';
      p.style.color = '#cbd5e1';
      p.textContent = item.body;
      div.appendChild(strong);
      div.appendChild(p);
      findingsEl.appendChild(div);
    }

    previewEl.textContent = res.snippet;
  }

  async function hydrateCheckoutConfig() {
    try {
      const resp = await fetch('./checkout-config.json', { cache: 'no-store' });
      if (!resp.ok) return;
      const cfg = await resp.json();

      updateCountdown(cfg.sunsetDeadline);

      if (cfg.npmAuditCommand) {
        const cmdEl = document.getElementById('cli-command');
        if (cmdEl) cmdEl.textContent = cfg.npmAuditCommand;
      }

      if (cfg.githubRepoUrl) {
        const ghEl = document.getElementById('github-repo-link');
        if (ghEl) ghEl.href = cfg.githubRepoUrl;
      }

      if (cfg.supportUrl) {
        const supportEl = document.getElementById('support-link');
        if (supportEl) {
          supportEl.href = cfg.supportUrl;
        }
      }

      const kit = cfg.products && cfg.products.kit;
      if (kit) {
        if (kit.badge) document.getElementById('kit-badge').textContent = kit.badge;
        if (kit.name) document.getElementById('kit-name').textContent = kit.name;
        if (kit.priceUsd !== undefined) document.getElementById('kit-price').textContent = String(kit.priceUsd);
        if (kit.billingLabel) document.getElementById('kit-billing').textContent = kit.billingLabel;
        if (kit.ctaText) document.getElementById('kit-cta').textContent = kit.ctaText;
        if (kit.checkoutUrl) document.getElementById('kit-cta').href = kit.checkoutUrl;
        if (kit.deliveryNote) document.getElementById('kit-note').textContent = kit.deliveryNote;
      }

      const team = cfg.products && cfg.products.teamSuite;
      if (team) {
        if (team.badge) document.getElementById('team-badge').textContent = team.badge;
        if (team.name) document.getElementById('team-name').textContent = team.name;
        if (team.priceUsd !== undefined) document.getElementById('team-price').textContent = String(team.priceUsd);
        if (team.billingLabel) document.getElementById('team-billing').textContent = team.billingLabel;
        if (team.ctaText) document.getElementById('team-cta').textContent = team.ctaText;
        if (team.checkoutUrl) document.getElementById('team-cta').href = team.checkoutUrl;
        if (team.deliveryNote) document.getElementById('team-note').textContent = team.deliveryNote;
      }
    } catch {
      // Fallback to static HTML defaults when opened via file://
      updateCountdown('2027-03-31T23:59:59Z');
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    updateCountdown('2027-03-31T23:59:59Z');
    hydrateCheckoutConfig();

    try {
      const params = new URLSearchParams(window.location.search);
      if (params.get('checkout') === 'success') {
        const banner = document.querySelector('.sunset-banner');
        if (banner) {
          banner.style.background = 'linear-gradient(90deg, #065f46, #047857, #065f46)';
          banner.innerHTML = '<strong>PURCHASE CONFIRMED — THANK YOU!</strong> Your <code>ls-migration-kit-v1.0.0.zip</code> download and License Key are ready in your Polar.sh receipt email &amp; Customer Portal.';
        }
      }
    } catch {
      // ignore URL parse issues
    }

    const codeInput = document.getElementById('code-input');
    codeInput.value = PRESETS.nextjs;
    renderAnalysis();

    codeInput.addEventListener('input', renderAnalysis);

    document.querySelectorAll('.preset-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.preset-btn').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        const key = btn.getAttribute('data-preset');
        if (PRESETS[key]) {
          codeInput.value = PRESETS[key];
          renderAnalysis();
        }
      });
    });

    const copyBtn = document.getElementById('copy-cli-btn');
    copyBtn.addEventListener('click', async () => {
      const cmd = document.getElementById('cli-command').textContent;
      try {
        await navigator.clipboard.writeText(cmd);
        copyBtn.textContent = 'Copied!';
        setTimeout(() => {
          copyBtn.textContent = 'Copy';
        }, 1600);
      } catch {
        copyBtn.textContent = 'Select & Copy';
      }
    });
  });
})();
