import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createStaticSiteServer } from '../docs/serve.mjs';

const SITE_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../docs');

test('Static site serves index.html, checkout-config.json ($29/$149), app.js, and blocks path traversal', async () => {
  const cfgRaw = fs.readFileSync(path.join(SITE_DIR, 'checkout-config.json'), 'utf8');
  const cfg = JSON.parse(cfgRaw);
  assert.equal(cfg.products.kit.priceUsd, 29);
  assert.equal(cfg.products.dfy.priceUsd, 149);

  const server = createStaticSiteServer(SITE_DIR);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));

  try {
    const { port } = server.address();
    const indexResp = await fetch(`http://127.0.0.1:${port}/`);
    assert.equal(indexResp.status, 200);
    const html = await indexResp.text();
    assert.ok(html.includes('Interactive Webhook Handler Compatibility Checker'));
    assert.ok(html.includes('Zero-Rewrite Migration Kit'));
    assert.ok(html.includes('2-Hour Done-For-You Migration PR'));
    assert.ok(html.includes('subscription_migrated'));
    // Ensure zero external HTTP script/style CDNs that could 404 or leak visitor IPs
    assert.ok(!/https?:\/\/cdn\./i.test(html));

    const cfgResp = await fetch(`http://127.0.0.1:${port}/checkout-config.json`);
    assert.equal(cfgResp.status, 200);
    const servedCfg = await cfgResp.json();
    assert.equal(servedCfg.products.kit.priceUsd, 29);

    const jsResp = await fetch(`http://127.0.0.1:${port}/app.js`);
    assert.equal(jsResp.status, 200);

    // Verify path traversal is blocked
    const traversalResp = await fetch(`http://127.0.0.1:${port}/..%2FREADME.md`);
    assert.equal(traversalResp.status, 403);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
