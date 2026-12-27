// An Incident page's link-preview card, /og/<lang>/<slug>.png (edge/og.mjs): the bucket's PNG, else the site's og.png.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ogResponse } from '../edge/og.mjs';
import * as entry from '../functions/og/[lang]/[name].js';

const CARD = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 1]);
const SITE_PNG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 2]);
// A fake R2 binding (cards: key -> bytes) and Pages' static files, each recording what it was asked.
const store = (cards = {}, reads = []) => ({ get: async (key) => { reads.push(key); return key in cards ? { arrayBuffer: async () => cards[key].buffer } : null; } });
const assets = (asked = [], status = 200) => ({ fetch: async (req) => { asked.push(req); return new Response(status === 200 ? SITE_PNG : '<html>', { status, headers: { 'content-type': status === 200 ? 'image/png' : 'text/html', etag: '"e"', 'content-security-policy': "default-src 'none'" } }); } });
const URL_OF = (lang, name) => `https://patchticker.com/og/${lang}/${name}`;
const bytes = async (res) => new Uint8Array(await res.arrayBuffer());

test('a drawn card answers from the bucket as image/png, kept an hour', async () => {
  const reads = [];
  const asked = [];
  const res = await ogResponse({ DATA: store({ 'og/ko/CVE-2026-123158.png': CARD }, reads), ASSETS: assets(asked) }, URL_OF('ko', 'CVE-2026-123158.png'), 'ko', 'CVE-2026-123158.png');
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-type'), 'image/png');
  assert.equal(res.headers.get('cache-control'), 'public, max-age=3600');
  assert.deepEqual(await bytes(res), CARD);
  assert.deepEqual(reads, ['og/ko/CVE-2026-123158.png']);
  assert.equal(asked.length, 0);
  const en = await ogResponse({ DATA: store({ 'og/en/hn-42.png': CARD }), ASSETS: assets() }, URL_OF('en', 'hn-42.png'), 'en', 'hn-42.png');
  assert.deepEqual(await bytes(en), CARD);
});

test('a card not drawn yet answers the site\'s og.png: 200, image/png, five minutes, none of the asset\'s own headers', async () => {
  const asked = [];
  const res = await ogResponse({ DATA: store(), ASSETS: assets(asked) }, URL_OF('en', 'u-0123456789ab.png'), 'en', 'u-0123456789ab.png');
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-type'), 'image/png');
  assert.equal(res.headers.get('cache-control'), 'public, max-age=300');
  assert.equal(res.headers.get('etag'), null);
  assert.equal(res.headers.get('content-security-policy'), null);
  assert.deepEqual(await bytes(res), SITE_PNG);
  assert.equal(asked.length, 1);
  assert.equal(asked[0].method, 'GET');
  assert.equal(asked[0].url, 'https://patchticker.com/og.png');
});

test('any other language or name answers 404 without reading the bucket or the static files', async () => {
  for (const [lang, name] of [['ja', 'CVE-2026-1234.png'], ['de', 'CVE-2026-1234.png'], ['', 'CVE-2026-1234.png'],
    ['ko', 'CVE-2026-1234'], ['ko', 'CVE-2026-1234.jpg'], ['ko', 'CVE-2026-1234.png.png'], ['ko', '../vendors.json'],
    ['ko', '..%2Fvendors.png'], ['ko', 'cve-2026-1234.png'], ['ko', '.png'], ['en', 'u-xyz.png']]) {
    const reads = [];
    const asked = [];
    const res = await ogResponse({ DATA: store({}, reads), ASSETS: assets(asked) }, URL_OF(lang, name), lang, name);
    assert.equal(res.status, 404, `${lang}/${name}`);
    assert.deepEqual([reads.length, asked.length], [0, 0], `${lang}/${name}`);
  }
});

test('a bucket that cannot be read answers 503, never the fallback; so does a missing og.png', async () => {
  const name = 'CVE-2026-1234.png';
  for (const DATA of [{ get: async () => { throw new Error('R2 down'); } },
    { get: async () => ({ arrayBuffer: async () => { throw new Error('read cut'); } }) }]) {
    const asked = [];
    const res = await ogResponse({ DATA, ASSETS: assets(asked) }, URL_OF('ko', name), 'ko', name);
    assert.equal(res.status, 503);
    assert.equal(res.headers.get('retry-after'), '600');
    assert.equal(asked.length, 0);
  }
  assert.equal((await ogResponse({ DATA: store(), ASSETS: assets([], 404) }, URL_OF('ko', name), 'ko', name)).status, 503);
});

// The entry file: HEAD as GET, without the body; the fallback is asked by a plain GET even when the visitor's HEAD
// carries a validator, so it is never a bodiless answer or a 304.
test('the entry file answers HEAD as GET, without the body', async () => {
  for (const cards of [{ 'og/ko/CVE-2026-1234.png': CARD }, {}]) {
    const asked = [];
    const context = (method) => ({ request: new Request(URL_OF('ko', 'CVE-2026-1234.png'), { method, headers: { 'if-none-match': '"e"' } }),
      env: { DATA: store(cards), ASSETS: assets(asked) }, params: { lang: 'ko', name: 'CVE-2026-1234.png' }, waitUntil: () => {} });
    const get = await entry.onRequestGet(context('GET'));
    const head = await entry.onRequestHead(context('HEAD'));
    assert.equal(get.status, 200);
    assert.equal(head.status, 200);
    assert.deepEqual([...head.headers], [...get.headers]);
    assert.equal((await head.arrayBuffer()).byteLength, 0);
    for (const req of asked) assert.deepEqual([req.method, req.headers.get('if-none-match')], ['GET', null]);
  }
  const miss = await entry.onRequestHead({ request: new Request(URL_OF('ja', 'x.png'), { method: 'HEAD' }), env: { DATA: store(), ASSETS: assets() }, params: { lang: 'ja', name: 'x.png' }, waitUntil: () => {} });
  assert.equal(miss.status, 404);
});
