import fs from 'node:fs';

const defaultLinksUrl = new URL('./links.json', import.meta.url);
const DEFAULT_LINKS = JSON.parse(fs.readFileSync(defaultLinksUrl, 'utf8'));

function createColors(enabled) {
  if (!enabled) {
    const id = (s) => String(s);
    return { bold: id, dim: id, red: id, yellow: id, green: id, cyan: id, magenta: id };
  }
  return {
    bold: (s) => `\x1b[1m${s}\x1b[22m`,
    dim: (s) => `\x1b[2m${s}\x1b[22m`,
    red: (s) => `\x1b[31m${s}\x1b[39m`,
    yellow: (s) => `\x1b[33m${s}\x1b[39m`,
    green: (s) => `\x1b[32m${s}\x1b[39m`,
    cyan: (s) => `\x1b[36m${s}\x1b[39m`,
    magenta: (s) => `\x1b[35m${s}\x1b[39m`
  };
}

/**
 * Formats the terminal report for developers running `npx ls-sunset-audit`.
 */
export function formatTerminalReport(report, options = {}) {
  const links = { ...DEFAULT_LINKS, ...(options.links || {}) };
  const c = createColors(options.color !== false);
  const out = [];

  out.push('');
  out.push(c.bold('========================================================================'));
  out.push(c.bold('  LEMON SQUEEZY SUNSET AUDIT  |  Hard Shutdown: March 31, 2027'));
  out.push(c.bold('========================================================================'));
  out.push(`  ${c.dim('Scanned Path:')}      ${report.targetDir}`);
  out.push(`  ${c.dim('Mode:')}              100% Offline Local Scan (Zero Secrets Read/Sent)`);
  out.push(`  ${c.dim('Files Scanned:')}     ${report.filesScanned} (${report.filesWithFindings} with Lemon Squeezy coupling)`);
  out.push(`  ${c.dim('Sunset Countdown:')}  ${c.yellow(`${report.daysUntilSunset} days remaining until payment cutoff`)}`);
  out.push('');

  if (report.summary.totalFindings === 0) {
    out.push(`  ${c.green('✓ Zero Lemon Squeezy references detected in this project.')}`);
    out.push('');
    return out.join('\n');
  }

  const tierColor =
    report.complexityTier === 'CRITICAL'
      ? c.red
      : report.complexityTier === 'HIGH'
      ? c.yellow
      : c.cyan;

  out.push(
    `  ${c.bold('Complexity Score:')}  ${tierColor(`${report.score}/100 (${report.complexityTier})`)}  |  Est. Manual Rewrite: ~${report.estimatedManualHours} hrs`
  );
  out.push(`  ${c.bold('Best Fit Target:')}   ${c.green(report.recommendedTarget)}`);
  out.push('');

  // Inventory Summary
  out.push(c.bold('  1. DETECTED LEMON SQUEEZY SURFACE AREA'));
  out.push('  ----------------------------------------------------------------------');
  out.push(`  - Total Touchpoints:     ${report.summary.totalFindings}`);
  out.push(
    `  - Webhook Events (${report.summary.webhookEvents.length}):   ${
      report.summary.webhookEvents.length > 0 ? report.summary.webhookEvents.join(', ') : 'None'
    }`
  );
  out.push(
    `  - Env Vars (${report.summary.envVars.length}):         ${
      report.summary.envVars.length > 0 ? report.summary.envVars.map((e) => e.name).join(', ') : 'None'
    }`
  );
  out.push(
    `  - License Key Coupling:  ${report.summary.hasLicensing ? c.red('YES (Hard Stripe Managed Payments Blocker!)') : c.green('No')}`
  );
  out.push(
    `  - X-Signature HMAC:      ${report.summary.hasWebhookHmac ? c.yellow('YES (Requires Webhook Bridge or Rewrite)') : 'No'}`
  );
  out.push('');

  // Breaking Gaps
  if (report.breakingGaps.length > 0) {
    out.push(c.bold('  2. CRITICAL BREAKING GAPS (POLAR.SH vs STRIPE MANAGED PAYMENTS)'));
    out.push('  ----------------------------------------------------------------------');
    for (const gap of report.breakingGaps) {
      const badge = gap.severity === 'CRITICAL' ? c.red(`[${gap.severity}]`) : c.yellow(`[${gap.severity}]`);
      out.push(`  ${badge} ${c.bold(gap.title)} (${gap.provider})`);
      out.push(`     ${gap.detail}`);
      out.push('');
    }
  }

  // File-by-File Findings (top 25 in terminal so output stays crisp)
  out.push(c.bold('  3. CODEBASE LOCATIONS'));
  out.push('  ----------------------------------------------------------------------');
  const shown = report.findings.slice(0, 25);
  for (const f of shown) {
    out.push(`  - ${c.cyan(`${f.file}:${f.line}`)}  [${f.category}] ${f.title}`);
    out.push(`    ${c.dim(f.snippet)}`);
  }
  if (report.findings.length > shown.length) {
    out.push(`  ... and ${report.findings.length - shown.length} more findings (pass --markdown LS_MIGRATION_REPORT.md for full table).`);
  }
  out.push('');

  // Clear Upgrade / Fast-Track CTAs
  out.push(c.bold('  4. FASTEST MIGRATION PATHS (SKIP THE BILLING REWRITE)'));
  out.push('  ----------------------------------------------------------------------');
  out.push(`  ${c.green('★ Option A — Self-Serve in 10 Minutes:')} ${c.bold(`${links.kit.name} (${links.kit.priceDisplay})`)}`);
  out.push(`    ${links.kit.tagline}`);
  out.push(`    -> Get the Kit: ${c.cyan(links.kit.url)}`);
  out.push('');
  out.push(`  ${c.magenta('★ Option B — Zero Engineering Effort:')} ${c.bold(`${links.doneForYou.name} (${links.doneForYou.priceDisplay})`)}`);
  out.push(`    ${links.doneForYou.tagline}`);
  out.push(`    -> Book 2h Migration PR: ${c.cyan(links.doneForYou.url)}`);
  out.push('========================================================================');
  out.push('');

  return out.join('\n');
}

/**
 * Generates a comprehensive Markdown report (`LS_MIGRATION_REPORT.md`).
 */
export function formatMarkdownReport(report, options = {}) {
  const links = { ...DEFAULT_LINKS, ...(options.links || {}) };
  const lines = [];

  lines.push('# Lemon Squeezy March 31, 2027 Migration Audit Report');
  lines.push('');
  lines.push(`- **Generated:** \`${report.scannedAt}\``);
  lines.push(`- **Mode:** 100% Offline Local Scan (Zero secrets read or transmitted)`);
  lines.push(`- **Hard Shutdown Deadline:** **March 31, 2027** (${report.daysUntilSunset} days remaining)`);
  lines.push(`- **Migration Complexity Score:** **${report.score}/100 (${report.complexityTier})** (~${report.estimatedManualHours} hours manual rewrite)`);
  lines.push(`- **Recommended Target Platform:** **${report.recommendedTarget}**`);
  lines.push('');

  if (report.summary.totalFindings === 0) {
    lines.push('> No Lemon Squeezy SDKs, API routes, webhooks, or environment variables were found in this repository.');
    return lines.join('\n') + '\n';
  }

  lines.push('## 1. Executive Comparison: Polar.sh vs. Stripe Managed Payments');
  lines.push('');
  lines.push('| Capability | Your Codebase Uses? | Polar.sh (MoR) | Stripe Managed Payments (MoR) |');
  lines.push('| :--- | :---: | :--- | :--- |');
  lines.push(`| **Merchant of Record (Global VAT/Sales Tax)** | Yes | Built-in (\`5% + $0.50\`) | Built-in |`);
  lines.push(
    `| **Native License Keys & Activation Limits** | **${report.summary.hasLicensing ? 'YES' : 'No'}** | **Built-in** (\`benefit_grant\` + \`/license-keys/validate\`) | **MISSING (Hard Blocker)** |`
  );
  lines.push(
    `| **Hosted Digital File Downloads** | **${report.summary.hasDigitalGoods ? 'YES' : 'No'}** | **Built-in** | **MISSING** |`
  );
  lines.push(
    `| **Legacy \`X-Signature\` + JSON:API Webhooks** | **${report.summary.hasWebhookHmac ? 'YES' : 'No'}** | Via **Zero-Rewrite Bridge** (\`webhook-signature\`) | Via **Zero-Rewrite Bridge** (\`Stripe-Signature\`) |`
  );
  lines.push(
    `| **\`subscription_migrated\` \`"expired"\` Trap Safe** | **${
      report.summary.hasSubscriptionEvents ? (report.summary.hasMigratedGuard ? 'Guarded' : 'VULNERABLE') : 'N/A'
    }** | Handled automatically by Bridge | **High Risk** if unguarded |`
  );
  lines.push('');

  if (report.breakingGaps.length > 0) {
    lines.push('## 2. Critical Breaking Gaps Identified');
    lines.push('');
    for (const gap of report.breakingGaps) {
      lines.push(`### [${gap.severity}] ${gap.title} (*${gap.provider}*)`);
      lines.push(gap.detail);
      lines.push('');
    }
  }

  lines.push('## 3. Environment Variables & Webhook Events Inventory');
  lines.push('');
  lines.push('### Environment Variables (Values Redacted)');
  if (report.summary.envVars.length === 0) {
    lines.push('- None detected.');
  } else {
    for (const env of report.summary.envVars) {
      lines.push(`- \`${env.name}\` (${env.locations.join(', ')})`);
    }
  }
  lines.push('');

  lines.push('### Webhook Events Handled');
  if (report.summary.webhookEvents.length === 0) {
    lines.push('- None detected.');
  } else {
    for (const ev of report.summary.webhookEvents) {
      lines.push(`- \`${ev}\``);
    }
  }
  lines.push('');

  lines.push('## 4. Complete File & Line Inventory');
  lines.push('');
  lines.push('| Location | Category | Severity | Finding | Code Snippet (Redacted) |');
  lines.push('| :--- | :--- | :---: | :--- | :--- |');
  for (const f of report.findings) {
    const safeSnippet = f.snippet.replace(/\|/g, '\\|').replace(/`/g, "'");
    lines.push(`| \`${f.file}:${f.line}\` | \`${f.category}\` | **${f.severity.toUpperCase()}** | ${f.title} | \`${safeSnippet}\` |`);
  }
  lines.push('');

  lines.push('## 5. Fast-Track Migration Options');
  lines.push('');
  lines.push(`1. **[${links.kit.name} (${links.kit.priceDisplay})](${links.kit.url})** — ${links.kit.tagline}`);
  lines.push(`2. **[${links.doneForYou.name} (${links.doneForYou.priceDisplay})](${links.doneForYou.url})** — ${links.doneForYou.tagline}`);
  lines.push(`3. **[Interactive Webhook Compatibility Checker & Technical Guide](${links.webAnalyzerUrl})**`);
  lines.push('');

  return lines.join('\n');
}

export { DEFAULT_LINKS };
