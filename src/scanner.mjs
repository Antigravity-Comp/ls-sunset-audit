import fs from 'node:fs';
import path from 'node:path';

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  '.hg',
  '.svn',
  'dist',
  'build',
  'out',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.turbo',
  '.vercel',
  '.wrangler',
  'coverage',
  'vendor',
  'venv',
  '.venv',
  '__pycache__',
  '.mypy_cache',
  '.pytest_cache',
  'target',
  'tmp',
  '.cache'
]);

const CODE_EXTENSIONS = new Set([
  '.js', '.jsx', '.mjs', '.cjs',
  '.ts', '.tsx', '.mts', '.cts',
  '.py',
  '.go',
  '.php',
  '.rb',
  '.vue', '.svelte', '.astro',
  '.html', '.ejs', '.hbs', '.twig', '.blade.php',
  '.json', '.toml', '.yaml', '.yml', '.mod', '.lock'
]);

const MANIFEST_BASENAMES = new Set([
  'package.json',
  'requirements.txt',
  'pyproject.toml',
  'Pipfile',
  'go.mod',
  'composer.json',
  'Gemfile'
]);

const MAX_FILE_BYTES = 2 * 1024 * 1024; // 2 MiB per file cap to keep memory tiny

const RULES = [
  // 1. SDKs & Manifest Dependencies
  {
    id: 'sdk-js-official',
    category: 'sdk',
    severity: 'high',
    title: '@lemonsqueezy/lemonsqueezy.js SDK',
    regex: /@lemonsqueezy\/lemonsqueezy\.js\b/g,
    weight: 10,
    polarNote: 'Replace with @polar-sh/sdk or keep legacy webhook shapes via Zero-Rewrite Bridge.',
    stripeNote: 'Replace with stripe SDK; note API responses are non-JSON:API.'
  },
  {
    id: 'sdk-other-lang',
    category: 'sdk',
    severity: 'high',
    title: 'Lemon Squeezy Language SDK / Package',
    regex: /(?:["']lemonsqueezy\/lemonsqueezy["']|["']laravel-lemonsqueezy["']|\blemonsqueezy-python\b|\blemonsqueezy-go\b|\bgem\s+["']lemonsqueezy["'])/g,
    weight: 10,
    polarNote: 'Migrate to Polar Python/TS/PHP SDK or REST API v1.',
    stripeNote: 'Migrate to stripe-python / stripe-go / stripe-php / stripe-ruby.'
  },
  {
    id: 'sdk-method-calls',
    category: 'sdk',
    severity: 'medium',
    title: 'Lemon Squeezy SDK Helper Call',
    regex: /\b(?:lemonSqueezySetup|createCheckout|getSubscription|listSubscriptions|updateSubscription|cancelSubscription|listProducts|listVariants|getCustomer|listOrders)\s*\(/g,
    weight: 6,
    polarNote: 'Maps 1:1 to polar.checkouts.create / polar.subscriptions.* with variant-map.json.',
    stripeNote: 'Maps to stripe.checkout.sessions.create / stripe.subscriptions.*.'
  },
  {
    id: 'sdk-license-calls',
    category: 'licensing',
    severity: 'critical',
    title: 'Lemon Squeezy License Validation/Activation SDK Call',
    regex: /\b(?:validateLicense|activateLicense|deactivateLicense|getLicenseKey|listLicenseKeys|updateLicenseKey)\s*\(/g,
    weight: 18,
    polarNote: 'Supported natively via Polar License Keys Benefit (/v1/customer-portal/license-keys/validate|activate|deactivate).',
    stripeNote: 'BREAKING: Stripe Managed Payments has NO native license key generation, activation, or validation.'
  },

  // 2. Direct REST API Routes
  {
    id: 'api-licenses-endpoint',
    category: 'licensing',
    severity: 'critical',
    title: 'Lemon Squeezy License API Endpoint (/v1/licenses/* or /v1/license-keys)',
    regex: /api\.lemonsqueezy\.com\/v1\/(?:licenses\/(?:activate|validate|deactivate)|license-keys(?:\/[^\s"'`]*)?|license-key-instances(?:\/[^\s"'`]*)?)/g,
    weight: 20,
    polarNote: 'Polar provides native drop-in license key validation & activation limits.',
    stripeNote: 'HARD BLOCKER: Stripe Managed Payments will NOT issue or validate license keys after March 31, 2027.'
  },
  {
    id: 'api-files-affiliates',
    category: 'digital_goods',
    severity: 'high',
    title: 'Lemon Squeezy Files or Affiliates Endpoint (/v1/files, /v1/affiliates)',
    regex: /api\.lemonsqueezy\.com\/v1\/(?:files|affiliates)(?:\/[^\s"'`]*)?/g,
    weight: 14,
    polarNote: 'Polar supports native Downloadable Files benefits; check affiliate needs.',
    stripeNote: 'BREAKING: Stripe Managed Payments has NO hosted digital file delivery or native affiliates.'
  },
  {
    id: 'api-rest-v1',
    category: 'api_route',
    severity: 'high',
    title: 'Lemon Squeezy REST v1 Endpoint (api.lemonsqueezy.com/v1/*)',
    regex: /api\.lemonsqueezy\.com\/v1\/(?!licenses\/|license-keys|license-key-instances|files|affiliates)([a-z0-9_-]+(?:\/[a-z0-9_${}-]+)*)/gi,
    weight: 10,
    polarNote: 'Replace with api.polar.sh/v1/* + variant-map.json.',
    stripeNote: 'Replace with api.stripe.com/v1/*.'
  },

  // 3. Webhook HMAC Verification
  {
    id: 'webhook-x-signature',
    category: 'webhook_hmac',
    severity: 'critical',
    title: 'Lemon Squeezy X-Signature Header Check',
    regex: /["'`](?:x-signature|X-Signature|HTTP_X_SIGNATURE)["'`]/g,
    weight: 15,
    polarNote: 'Polar uses Standard Webhooks (webhook-id, webhook-timestamp, webhook-signature v1,<base64>). Zero-Rewrite Bridge translates & re-signs X-Signature automatically.',
    stripeNote: 'Stripe uses Stripe-Signature (t=...,v1=<hex>). Incompatible with raw body hex HMAC without bridge.'
  },
  {
    id: 'webhook-x-event-name',
    category: 'webhook_hmac',
    severity: 'medium',
    title: 'Lemon Squeezy X-Event-Name Header Check',
    regex: /["'`](?:x-event-name|X-Event-Name|HTTP_X_EVENT_NAME)["'`]/g,
    weight: 5,
    polarNote: 'Zero-Rewrite Bridge injects X-Event-Name automatically from Polar event.type.',
    stripeNote: 'Stripe omits X-Event-Name; event type lives inside body.type.'
  },

  // 4. Webhook Event Handlers
  {
    id: 'event-order',
    category: 'webhook_event',
    severity: 'high',
    title: 'Order Webhook Event Handler (order_created / order_refunded)',
    regex: /\b(?:order_created|order_refunded)\b/g,
    weight: 8,
    polarNote: 'Maps from Polar order.paid / order.created / order.refunded.',
    stripeNote: 'Maps from Stripe checkout.session.completed / charge.refunded (different schema).'
  },
  {
    id: 'event-subscription',
    category: 'webhook_event',
    severity: 'high',
    title: 'Subscription Lifecycle Webhook Handler',
    regex: /\b(?:subscription_created|subscription_updated|subscription_cancelled|subscription_resumed|subscription_expired|subscription_paused|subscription_unpaused|subscription_plan_changed)\b/g,
    weight: 10,
    polarNote: 'Maps from Polar subscription.created / updated / active / canceled / revoked.',
    stripeNote: 'Maps from customer.subscription.* (beware status="expired" trap during migration!).'
  },
  {
    id: 'event-subscription-payment',
    category: 'webhook_event',
    severity: 'high',
    title: 'Subscription Renewal Payment Handler',
    regex: /\b(?:subscription_payment_success|subscription_payment_failed|subscription_payment_recovered|subscription_payment_refunded)\b/g,
    weight: 10,
    polarNote: 'Maps from Polar order.paid (billing_reason="subscription_cycle").',
    stripeNote: 'Maps from Stripe invoice.payment_succeeded / invoice.payment_failed.'
  },
  {
    id: 'event-license-key',
    category: 'licensing',
    severity: 'critical',
    title: 'License Key Webhook Handler (license_key_created / license_key_updated)',
    regex: /\b(?:license_key_created|license_key_updated)\b/g,
    weight: 18,
    polarNote: 'Maps cleanly from Polar benefit_grant.created / benefit_grant.updated (type="license_keys").',
    stripeNote: 'BREAKING: Stripe never emits license_key_created. Requires external licensing service or Polar.'
  },
  {
    id: 'event-subscription-migrated',
    category: 'migration_guard',
    severity: 'info',
    title: 'subscription_migrated Guard Present',
    regex: /["'`]subscription_migrated["'`]/g,
    weight: 0,
    polarNote: 'Good: explicit migration event awareness detected.',
    stripeNote: 'Ensure subscription_migrated does NOT revoke access when status === "expired".'
  },

  // 5. JSON:API Payload Coupling
  {
    id: 'payload-custom-data',
    category: 'payload_schema',
    severity: 'high',
    title: 'JSON:API meta.custom_data Coupling',
    regex: /\b(?:meta\.custom_data|meta\?\.\s*custom_data|\[["']custom_data["']\]|checkout\[custom\])/g,
    weight: 8,
    polarNote: 'Polar stores custom checkout fields in data.metadata (translated to meta.custom_data by Bridge).',
    stripeNote: 'Stripe stores metadata on session.metadata / subscription.metadata (not meta.custom_data).'
  },
  {
    id: 'payload-data-attributes',
    category: 'payload_schema',
    severity: 'medium',
    title: 'JSON:API data.attributes Coupling (first_order_item, variant_id, urls)',
    regex: /\b(?:data\.attributes\.(?:first_order_item|variant_id|product_id|user_email|status|urls|renews_at|ends_at)|attributes\[["'](?:variant_id|first_order_item|user_email)["']\])/g,
    weight: 8,
    polarNote: 'Zero-Rewrite Bridge synthesizes exact data.attributes + variant_id lookup.',
    stripeNote: 'Stripe uses flat snake_case objects + nested line_items expansion.'
  },

  // 6. Checkout Overlays & Hosted URLs
  {
    id: 'checkout-overlay',
    category: 'checkout_ui',
    severity: 'medium',
    title: 'Lemon.js Checkout Overlay / Hosted Buy URL',
    regex: /(?:assets\.lemonsqueezy\.com\/lemon\.js|createLemonSqueezy\s*\(|LemonSqueezy\.(?:Url\.Open|Setup)|[a-z0-9-]+\.lemonsqueezy\.com\/checkout\/buy\/[a-zA-Z0-9_-]+)/g,
    weight: 8,
    polarNote: 'Replace with @polar-sh/checkout embed script or Polar Checkout Links.',
    stripeNote: 'Replace with Stripe Payment Links or Embedded Checkout.'
  }
];

const ENV_KEY_REGEX = /\b((?:NEXT_PUBLIC_|VITE_|PUBLIC_)?LEMON_?SQUEEZY_[A-Z0-9_]+)\b/g;

function isEnvFile(basename) {
  return basename === '.env' || basename.startsWith('.env.');
}

function shouldScanFile(filePath) {
  const basename = path.basename(filePath);
  if (isEnvFile(basename)) return true;
  if (MANIFEST_BASENAMES.has(basename)) return true;
  if (basename.endsWith('.blade.php')) return true;
  const ext = path.extname(basename).toLowerCase();
  return CODE_EXTENSIONS.has(ext);
}

/**
 * Redacts any potential secret assignments or Bearer tokens on a line so
 * zero secret values ever leave the file reader or enter reports.
 */
export function redactLine(rawLine) {
  let line = rawLine.trim();
  if (line.length > 220) {
    line = line.slice(0, 220) + '...';
  }
  // Redact KEY=VALUE assignments
  line = line.replace(
    /([A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|SIGNATURE|STORE_ID|WEBHOOK)[A-Z0-9_]*\s*[:=]\s*)(["'`]?)[^\s"'`#]+(\2)/gi,
    '$1[REDACTED]'
  );
  // Redact JWT / Bearer / whsec_ / sk_live_ / polar_ tokens
  line = line.replace(/\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,})\b/g, '[REDACTED_JWT]');
  line = line.replace(/\b(whsec_[A-Za-z0-9+/=_-]{8,}|sk_(?:live|test)_[A-Za-z0-9]{8,}|polar_[a-z]+_[A-Za-z0-9_]{8,})\b/g, '[REDACTED_TOKEN]');
  return line;
}

/**
 * Walks targetDir offline without following symlinks outside the workspace.
 */
function collectFiles(rootDir) {
  const results = [];
  const stack = [rootDir];

  while (stack.length > 0) {
    const current = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name)) {
          stack.push(fullPath);
        }
      } else if (entry.isFile() && shouldScanFile(fullPath)) {
        try {
          const stat = fs.statSync(fullPath);
          if (stat.size <= MAX_FILE_BYTES) {
            results.push(fullPath);
          }
        } catch {
          // ignore unreadable files
        }
      }
    }
  }
  return results.sort();
}

/**
 * Scans a project directory completely offline and returns a structured audit report.
 */
export function scanProject(targetDir) {
  const resolvedRoot = path.resolve(targetDir);
  if (!fs.existsSync(resolvedRoot)) {
    throw new Error(`Target path does not exist: ${resolvedRoot}`);
  }

  const stat = fs.statSync(resolvedRoot);
  const files = stat.isFile() ? [resolvedRoot] : collectFiles(resolvedRoot);
  const baseDir = stat.isFile() ? path.dirname(resolvedRoot) : resolvedRoot;

  const findings = [];
  const envVarsFound = new Map(); // varName -> Set<relFile>
  const eventsFound = new Set();
  const categoriesFound = new Set();
  const languagesDetected = new Set();

  for (const filePath of files) {
    const relPath = path.relative(baseDir, filePath).replace(/\\/g, '/') || path.basename(filePath);
    const basename = path.basename(filePath);
    const ext = path.extname(basename).toLowerCase();

    if (['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx'].includes(ext)) languagesDetected.add('JavaScript/TypeScript');
    else if (ext === '.py') languagesDetected.add('Python');
    else if (ext === '.go') languagesDetected.add('Go');
    else if (ext === '.php' || basename.endsWith('.blade.php')) languagesDetected.add('PHP');
    else if (ext === '.rb') languagesDetected.add('Ruby');

    let content;
    try {
      content = fs.readFileSync(filePath, 'utf8');
    } catch {
      continue;
    }

    // Ignore binary files with NUL bytes
    if (content.includes('\u0000')) continue;

    const lines = content.split(/\r?\n/);

    // For .env* files: NEVER inspect or store secret values; extract ONLY Lemon Squeezy variable names!
    if (isEnvFile(basename)) {
      lines.forEach((line, idx) => {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) return;
        const eqIdx = trimmed.indexOf('=');
        if (eqIdx <= 0) return;
        const rawKey = trimmed.slice(0, eqIdx).replace(/^export\s+/, '').trim();
        if (/LEMON_?SQUEEZY/i.test(rawKey)) {
          if (!envVarsFound.has(rawKey)) envVarsFound.set(rawKey, new Set());
          envVarsFound.get(rawKey).add(`${relPath}:${idx + 1}`);
          categoriesFound.add('env_var');
          findings.push({
            ruleId: 'env-var-definition',
            category: 'env_var',
            severity: 'medium',
            title: `Environment Variable: ${rawKey}`,
            file: relPath,
            line: idx + 1,
            match: rawKey,
            snippet: `${rawKey}=[REDACTED]`
          });
        }
      });
      continue;
    }

    // Code & manifest scan
    lines.forEach((line, idx) => {
      // Env var references in code
      ENV_KEY_REGEX.lastIndex = 0;
      let envMatch;
      while ((envMatch = ENV_KEY_REGEX.exec(line)) !== null) {
        const varName = envMatch[1];
        if (!envVarsFound.has(varName)) envVarsFound.set(varName, new Set());
        envVarsFound.get(varName).add(`${relPath}:${idx + 1}`);
        categoriesFound.add('env_var');
        findings.push({
          ruleId: 'env-var-reference',
          category: 'env_var',
          severity: 'low',
          title: `Env Var Reference: ${varName}`,
          file: relPath,
          line: idx + 1,
          match: varName,
          snippet: redactLine(line)
        });
      }

      for (const rule of RULES) {
        rule.regex.lastIndex = 0;
        let match;
        while ((match = rule.regex.exec(line)) !== null) {
          const matchedText = match[0];
          categoriesFound.add(rule.category);
          if (rule.category === 'webhook_event' || rule.id === 'event-license-key' || rule.id === 'event-subscription-migrated') {
            eventsFound.add(matchedText);
          }
          findings.push({
            ruleId: rule.id,
            category: rule.category,
            severity: rule.severity,
            title: rule.title,
            file: relPath,
            line: idx + 1,
            match: matchedText,
            snippet: redactLine(line),
            polarNote: rule.polarNote,
            stripeNote: rule.stripeNote
          });
        }
      }
    });
  }

  // Compute deterministic complexity score & breaking gaps
  const uniqueRuleIds = new Set(findings.map((f) => f.ruleId));
  let rawScore = 0;
  for (const rule of RULES) {
    if (uniqueRuleIds.has(rule.id)) {
      rawScore += rule.weight;
    }
  }
  if (envVarsFound.size > 0) rawScore += 4;
  // Volume factor for multiple files touched
  const touchedFiles = new Set(findings.map((f) => f.file));
  rawScore += Math.min(20, touchedFiles.size * 3);

  const hasLicensing = categoriesFound.has('licensing');
  const hasDigitalGoods = categoriesFound.has('digital_goods');
  const hasWebhookHmac = categoriesFound.has('webhook_hmac');
  const hasSubscriptionEvents = uniqueRuleIds.has('event-subscription') || uniqueRuleIds.has('event-subscription-payment');
  const hasMigratedGuard = uniqueRuleIds.has('event-subscription-migrated');

  if (hasSubscriptionEvents && !hasMigratedGuard) {
    rawScore += 8;
  }

  const score = findings.length === 0 ? 0 : Math.min(100, Math.max(10, rawScore));

  let complexityTier = 'NONE';
  let estimatedManualHours = 0;
  if (score >= 70) {
    complexityTier = 'CRITICAL';
    estimatedManualHours = 14;
  } else if (score >= 45) {
    complexityTier = 'HIGH';
    estimatedManualHours = 9;
  } else if (score >= 20) {
    complexityTier = 'MODERATE';
    estimatedManualHours = 5;
  } else if (score > 0) {
    complexityTier = 'LOW';
    estimatedManualHours = 2;
  }

  // Build exact breaking gaps analysis
  const breakingGaps = [];

  if (hasLicensing) {
    breakingGaps.push({
      id: 'stripe-no-license-keys',
      severity: 'CRITICAL',
      provider: 'Stripe Managed Payments',
      title: 'Stripe Managed Payments Lacks Native License Keys',
      detail:
        'Your codebase uses Lemon Squeezy license keys (validation/activation API or license_key_* webhooks). Stripe Managed Payments does NOT generate, host, activate, or validate software license keys. Migrating to Stripe requires building or buying a third-party licensing server, whereas Polar.sh includes native License Key Benefits + customer validation endpoints out of the box.'
    });
  }

  if (hasDigitalGoods) {
    breakingGaps.push({
      id: 'stripe-no-files-affiliates',
      severity: 'HIGH',
      provider: 'Stripe Managed Payments',
      title: 'No Hosted File Delivery or Native Affiliate Tracking in Stripe Managed Payments',
      detail:
        'Detected /v1/files or /v1/affiliates usage. Stripe Managed Payments omits secure file downloads and affiliate management. Polar.sh natively supports downloadable file benefits.'
    });
  }

  if (hasWebhookHmac || categoriesFound.has('webhook_event')) {
    breakingGaps.push({
      id: 'webhook-signature-and-schema-mismatch',
      severity: 'HIGH',
      provider: 'Both (Without Bridge)',
      title: 'Incompatible Webhook Signatures & Non-JSON:API Payload Schemas',
      detail:
        'Lemon Squeezy signs raw bodies as hex HMAC-SHA256 in X-Signature and wraps payloads in JSON:API (meta.event_name, meta.custom_data, data.attributes). Polar.sh uses Standard Webhooks (webhook-signature v1,<base64>) and Stripe uses timestamped Stripe-Signature (t=...,v1=...) with completely different event names and object shapes — unless you drop in our Zero-Rewrite Webhook Compatibility Bridge.'
    });
  }

  if (hasSubscriptionEvents && !hasMigratedGuard) {
    breakingGaps.push({
      id: 'subscription-migrated-expired-trap',
      severity: 'CRITICAL',
      provider: 'Stripe Managed Payments Cutover',
      title: 'Unhandled `subscription_migrated` Status="expired" Revocation Trap',
      detail:
        'Subscription webhook handlers were found WITHOUT a `subscription_migrated` guard. When Lemon Squeezy migrates card subscribers to Stripe, it fires `subscription_migrated` with `data.attributes.status: "expired"`. Existing handlers that revoke user access on `"expired"` will accidentally lock out active paying subscribers during migration!'
    });
  }

  if (hasSubscriptionEvents) {
    breakingGaps.push({
      id: 'paypal-subscriptions-non-portable',
      severity: 'MEDIUM',
      provider: 'Stripe Managed Payments & Polar.sh',
      title: 'PayPal Subscribers Cannot Auto-Migrate Before March 31, 2027',
      detail:
        'PayPal recurring agreements on Lemon Squeezy cannot be transferred automatically to Stripe or Polar. Plan an automated re-checkout email sequence for PayPal-billed subscribers before March 31, 2027.'
    });
  }

  const recommendedTarget = hasLicensing || hasDigitalGoods ? 'Polar.sh (Merchant of Record + Native License Keys)' : 'Polar.sh (Fastest MoR Parity) or Stripe + Zero-Rewrite Bridge';

  const daysUntilSunset = Math.max(
    0,
    Math.ceil((Date.parse('2027-03-31T23:59:59Z') - Date.now()) / (1000 * 60 * 60 * 24))
  );

  return {
    scannedAt: new Date().toISOString(),
    targetDir: baseDir,
    filesScanned: files.length,
    filesWithFindings: touchedFiles.size,
    languagesDetected: Array.from(languagesDetected),
    daysUntilSunset,
    sunsetDate: '2027-03-31',
    score,
    complexityTier,
    estimatedManualHours,
    recommendedTarget,
    summary: {
      totalFindings: findings.length,
      envVars: Array.from(envVarsFound.entries()).map(([name, locs]) => ({
        name,
        locations: Array.from(locs)
      })),
      webhookEvents: Array.from(eventsFound).sort(),
      hasLicensing,
      hasDigitalGoods,
      hasWebhookHmac,
      hasSubscriptionEvents,
      hasMigratedGuard
    },
    breakingGaps,
    findings
  };
}
