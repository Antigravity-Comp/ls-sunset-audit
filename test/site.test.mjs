import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createStaticSiteServer } from '../docs/serve.mjs';

const SITE_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../docs');

test('Static site serves index.html, checkout-config.json ($29/$99 Polar MoR software compliant, zero mailto/placeholder emails), and blocks path traversal', async () => {
  const cfgRaw = fs.readFileSync(path.join(SITE_DIR, 'checkout-config.json'), 'utf8');
  const cfg = JSON.parse(cfgRaw);
  assert.equal(cfg.products.kit.priceUsd, 29);
  assert.equal(cfg.products.teamSuite.priceUsd, 99);
  assert.equal(cfg.supportUrl, 'https://github.com/Antigravity-Comp/ls-sunset-audit/issues');
  assert.equal(cfg.supportEmail, undefined);

  const server = createStaticSiteServer(SITE_DIR);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));

  try {
    const { port } = server.address();
    const indexResp = await fetch(`http://127.0.0.1:${port}/`);
    assert.equal(indexResp.status, 200);
    const html = await indexResp.text();
    assert.ok(html.includes('Interactive Webhook Handler Compatibility Checker'));
    assert.ok(html.includes('Zero-Rewrite Migration Kit'));
    assert.ok(html.includes('Team &amp; Multi-Store Automated Suite'));
    assert.ok(html.includes('subscription_migrated'));
    assert.ok(!/https?:\/\/cdn\./i.test(html));
    assert.ok(!/ls-sunset\.dev/i.test(html));
    assert.ok(!/mailto:/i.test(html));
    assert.ok(!/done-for-you|consulting/i.test(html));

    const cfgResp = await fetch(`http://127.0.0.1:${port}/checkout-config.json`);
    assert.equal(cfgResp.status, 200);
    const servedCfg = await cfgResp.json();
    assert.equal(servedCfg.products.kit.priceUsd, 29);
    assert.equal(servedCfg.products.teamSuite.priceUsd, 99);

    const jsResp = await fetch(`http://127.0.0.1:${port}/app.js`);
    assert.equal(jsResp.status, 200);
    const jsText = await jsResp.text();
    assert.ok(!/ls-sunset\.dev|mailto:/i.test(jsText));

    // Verify path traversal is blocked
    const traversalResp = await fetch(`http://127.0.0.1:${port}/..%2FREADME.md`);
    assert.equal(traversalResp.status, 403);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
