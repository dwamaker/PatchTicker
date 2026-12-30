// The site's one Function (web/_worker.js): which address gets which renderer, as Pages' own router matched them before
// it, the list of addresses that reach it (web/_routes.json), and the documents kept parsed between requests.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { test } from 'node:test';
import { readHeld, readVendors } from '../edge/shared.mjs';
import { knownVendor } from '../web/board.mjs';
import worker from '../web/_worker.js';

const SITE = 'https://patchticker.com';
// Every document but the lists' index missing; the keys asked for tell which renderer ran, and with what name.
async function ask(path, method = 'GET') {
  const keys = [];
  const files = [];
  const env = { DATA: { get: async (key) => { keys.push(key); return key === 'lists/index.json' ? { text: async () => '{"days":{"2026-11-26":1},"products":[]}' } : null; } },
    ASSETS: { fetch: async (req) => { files.push(new URL(req.url).pathname); return new Response('file', { headers: { 'content-type': 'text/html' } }); } } };
  const res = await worker.fetch(new Request(SITE + path, { method }), env, { waitUntil: () => {} });
  return { res, keys, files };
}
const READS = {
  '/i/CVE-2026-1234': 'pages/CVE-2026-1234.json',
  '/p/3e96ab9cc2cec1ca': 'check/p/3e96ab9cc2cec1ca.json',
  '/d/2026-11-26': 'lists/d/2026-11-26.json',
  '/d/': 'lists/index.json',
  '/p/': 'lists/index.json',
  '/feed.xml': 'board/feed.json',
  '/feed.xml?products=openssh': 'check/index.json',
  '/feed/all.xml': 'board/feed-all.json',
};

test('every address reaches its renderer in the three languages, with or without a "/" at the end, in any case', async () => {
  for (const [path, key] of Object.entries(READS)) {
    for (const pre of ['', '/en', '/ja', '/EN']) {
      const [bare, query = ''] = path.replace(/\/$/, '').split('?');
      for (const at of [bare, `${bare}/`]) {
        const { res, keys, files } = await ask(pre + at + (query && `?${query}`));
        assert.ok(keys.includes(key), `${pre}${at}: ${keys}`);
        assert.deepEqual(files, [], pre + at);
        const head = (await ask(pre + at + (query && `?${query}`), 'HEAD')).res;
        assert.deepEqual([head.status, [...head.headers], await head.text()], [res.status, [...res.headers], ''], pre + at);
      }
    }
  }
  assert.ok((await ask('/I/CVE-2026-1234')).keys.includes('pages/CVE-2026-1234.json')); // the folder in any case, the name as written
  for (const path of ['/og/ko/CVE-2026-1234.png', '/OG/ko/CVE-2026-1234.png/']) assert.deepEqual((await ask(path)).keys, ['og/ko/CVE-2026-1234.png']);
  for (const path of ['/sitemaps/incidents-0.xml', '/sitemaps/incidents-0.xml/']) assert.ok((await ask(path)).keys.length, path);
  for (const [path, lang] of [['/licenses', 'ko'], ['/en/licenses/', 'en'], ['/ja/licenses', 'ja']]) {
    assert.match(await (await ask(path)).res.text(), new RegExp(`<html lang="${lang}"`), path);
  }
});

test('the home page is the static file filled in; /en moves to /en/', async () => {
  for (const path of ['/', '/en/', '/?q=x', '//']) assert.deepEqual((await ask(path)).files, ['/'], path);
  const { res } = await ask('/en?q=x');
  assert.deepEqual([res.status, res.headers.get('location')], [301, `${SITE}/en/?q=x`]);
});

test('HEAD answers as GET does, without the body, on the other addresses too', async () => {
  for (const path of ['/', '//', '/en/', '/en?q=x', '/licenses', '/en/licenses', '/ja/licenses', '/og/ko/CVE-2026-1234.png', '/sitemaps/incidents-0.xml',
    '/sitemaps/products.xml', '/api/check', '/api/check?products=openssh', '/i/nope']) {
    const [get, head] = [(await ask(path)).res, (await ask(path, 'HEAD')).res];
    assert.deepEqual([head.status, [...head.headers], await head.text()], [get.status, [...get.headers], ''], path);
  }
});

test('any other address, and any method but GET and HEAD, is the static file\'s; /api/check answers every method', async () => {
  for (const path of ['/app.mjs', '/i/', '/i/a/b', '//i/a', '/fr/i/a', '/ja/', '/og/ko', '/og/ko/a/b', '/feed/x.xml', '/feedxxml', '/sitemaps/', '/api/other', '/licenses/x', '/en/en/d/']) {
    const { keys, files } = await ask(path);
    assert.deepEqual([keys, files.length], [[], 1], path);
  }
  for (const method of ['POST', 'OPTIONS', 'DELETE']) {
    for (const path of ['/', '/i/CVE-2026-1234', '/feed.xml']) assert.deepEqual((await ask(path, method)).files, [path], `${method} ${path}`);
    const { res, files } = await ask('/API/check/', method);
    assert.deepEqual([res.status, files], [405, []], method);
  }
  assert.equal((await ask('/api/check?q=openssh')).res.headers.get('content-type')?.startsWith('application/json'), true);
});

test('_routes.json sends every address of the Worker to it, and no file', () => {
  const { include, exclude } = JSON.parse(readFileSync(new URL('../web/_routes.json', import.meta.url), 'utf8'));
  assert.deepEqual(exclude, []);
  assert.ok(include.length <= 100); // Pages takes no more
  // Pages' matching: a rule without "*" takes the address with a "/" at the end too.
  const sent = (path) => include.some((rule) => (rule.endsWith('*') ? path.startsWith(rule.slice(0, -1)) : path === rule || path === `${rule}/`));
  const paths = Object.keys(READS).map((path) => path.split('?')[0].replace(/\/$/, ''));
  for (const pre of ['', '/en', '/ja']) for (const path of [...paths, '/licenses']) assert.ok(sent(pre + path), pre + path);
  for (const path of ['/', '/en', '/en/', '/og/ko/a.png', '/sitemaps/incidents-0.xml', '/api/check']) assert.ok(sent(path), path);
  const files = readdirSync(new URL('../web/', import.meta.url), { recursive: true }).map((f) => f.replaceAll('\\', '/'));
  assert.ok(files.includes('app.mjs') && files.includes('.well-known/api-catalog'));
  for (const file of files) assert.ok(!sent(`/${file}`), file);
});

// A fake R2 binding with etags and the conditional read: { text() }, or no body when the etag is the asked one.
function versioned(docs) {
  const bodies = [];
  return { docs, bodies, get: async (key, { onlyIf } = {}) => {
    if (!Object.hasOwn(docs, key)) return null;
    const { etag, doc } = docs[key];
    if (etag && onlyIf?.etagDoesNotMatch === etag) return { etag };
    return { etag, body: {}, text: async () => { bodies.push(key); return JSON.stringify(doc); } };
  } };
}
test('a held document is read again only when its etag changed, and then at once', async () => {
  const bucket = versioned({ 'held-a.json': { etag: '1', doc: { n: 1 } } });
  assert.deepEqual(await readHeld(bucket, 'held-a.json'), { n: 1 });
  assert.deepEqual(await readHeld(bucket, 'held-a.json'), { n: 1 });
  assert.equal(bucket.bodies.length, 1);
  bucket.docs['held-a.json'] = { etag: '2', doc: { n: 2 } };
  assert.deepEqual(await readHeld(bucket, 'held-a.json'), { n: 2 });
  assert.equal(bucket.bodies.length, 2);
  delete bucket.docs['held-a.json'];
  assert.equal(await readHeld(bucket, 'held-a.json'), null); // gone is gone, never the last one
  await assert.rejects(readHeld({ get: async () => { throw new Error('R2 down'); } }, 'held-a.json'));
  bucket.docs['held-a.json'] = { doc: { n: 3 } }; // no etag: read every time
  await readHeld(bucket, 'held-a.json');
  bucket.docs['held-a.json'] = { doc: { n: 4 } };
  assert.deepEqual(await readHeld(bucket, 'held-a.json'), { n: 4 });
});

test('a broken new version fails like any document, and the last good one still answers for its own etag', async () => {
  const bucket = versioned({ 'held-b.json': { etag: '1', doc: 1 } });
  await readHeld(bucket, 'held-b.json');
  await assert.rejects(readHeld({ get: async () => ({ etag: '2', body: {}, text: async () => '{' }) }, 'held-b.json'));
  assert.equal(await readHeld(bucket, 'held-b.json'), 1);
  assert.equal(bucket.bodies.length, 1);
});

test('the vendor spellings follow vendors.json while the Worker lives', async () => {
  const bucket = versioned({ 'vendors.json': { etag: '1', doc: { acme: 'ACME' } } });
  await readVendors(bucket);
  await readVendors(bucket);
  assert.deepEqual([knownVendor('acme'), bucket.bodies.length], ['ACME', 1]);
  bucket.docs['vendors.json'] = { etag: '2', doc: { acme: 'Acme' } };
  await readVendors(bucket);
  assert.equal(knownVendor('acme'), 'Acme');
  await assert.rejects(readVendors(versioned({})));
});
