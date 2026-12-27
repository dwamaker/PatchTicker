// The Board's large files read off the main thread: web/json-worker.js fetches and parses board/recent.json and the
// month files and hands the Incidents over a few a message; app.mjs getJson (inWorker) puts them back together, and
// reads here when no worker can start. Both run in node:vm.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';
import { withJapanese, giveJapanese } from '../web/board.mjs';

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
const workerSource = read('web/json-worker.js');
const app = read('web/app.mjs');

// A week of 21 Incidents (slices of 8: 8, 8, 5), with Korean and English twins for the Japanese reviver.
const week = {
  incidents: Array.from({ length: 21 }, (_, k) => ({ id: `CVE-2026-${k}`, summary: { ko: { title: `제목 ${k}` }, en: { title: `Title ${k}` } }, cves: [`CVE-2026-${k}`] })),
  since: '2026-12-06T00:00:00Z', status: { updated: 'u', total: 21 },
};
const answer = (body, status = 200) => async () => ({ ok: status < 400, status, text: async () => (typeof body === 'string' ? body : JSON.stringify(body)) });

// The worker script in its own context: onmessage given one request, every message it posts.
async function runWorker(fetch, data) {
  const posted = [];
  const ctx = vm.createContext({ fetch, postMessage: (m) => posted.push(structuredClone(m)) });
  vm.runInContext(workerSource, ctx);
  await ctx.onmessage({ data });
  return posted;
}

test('the worker posts the Incidents in slices of eight, then the other keys; put together they are the file', async () => {
  const posted = await runWorker(answer(week), { url: 'http://x/data/board/recent.json', name: 'board/recent.json', ja: false });
  assert.deepEqual(posted.map((m) => m.rows?.length ?? 'end'), [8, 8, 5, 'end']);
  const last = posted.at(-1);
  assert.equal(last.incidents, true);
  assert.deepEqual({ incidents: posted.flatMap((m) => m.rows || []), ...last.doc }, week);
});

test('the worker parses with the Japanese reviver when asked, and its copy is board.mjs withJapanese', async () => {
  const text = JSON.stringify(week);
  const posted = await runWorker(answer(text), { url: 'u', name: 'board/recent.json', ja: true });
  assert.deepEqual(posted.flatMap((m) => m.rows || []), JSON.parse(text, withJapanese).incidents);
  const line = (src) => src.match(/const withJapanese = (.+);/)[1];
  assert.equal(line(workerSource), line(read('web/board.mjs')));
});

test('the worker says a failure as the page would: HTTP status, network, broken JSON; a file of another shape whole', async () => {
  assert.deepEqual(await runWorker(answer('', 404), { url: 'u', name: 'board/2026-11.json', ja: false }), [{ error: 'board/2026-11.json: HTTP 404' }]);
  assert.deepEqual(await runWorker(async () => { throw new TypeError('Failed to fetch'); }, { url: 'u', name: 'n', ja: false }), [{ error: 'Failed to fetch' }]);
  assert.match((await runWorker(answer('{"incidents": ['), { url: 'u', name: 'n', ja: false }))[0].error, /JSON/);
  assert.deepEqual(await runWorker(answer({ months: ['2026-12'] }), { url: 'u', name: 'n', ja: false }), [{ doc: { months: ['2026-12'] } }]);
});

// app.mjs getJson and inWorker in node:vm. Worker: a fake that runs web/json-worker.js on its own fetch and posts its
// messages a task apart, as a real worker's arrive; null: no Worker at all (an old browser, and headers.test.mjs).
function page({ Worker = fakeWorker(answer(week)), pageFetch = answer(week), lang = 'ko', Abort = AbortController } = {}) {
  const asked = [];
  const limits = [];
  const ctx = vm.createContext({ AbortController: Abort, DOMException, URL, withJapanese, giveJapanese, lang, location: { href: 'http://127.0.0.1:8802/' },
    fetch: (url, init) => { asked.push(url); return pageFetch(url, init); }, window: {}, document: { hidden: false },
    setTimeout: (f, ms) => { if (ms) limits.push(f); else setTimeout(f); }, clearTimeout() {}, ...(Worker ? { Worker } : {}) });
  vm.runInContext(`const DATA_URL = '/data/'; ${app.match(/const SLOW_MS[\s\S]*?\n\};/)[0]}
    ${app.match(/const SLICED[\s\S]*?\n\}\n/)[0]} var api = { getJson, plainDocs };`, ctx);
  return { ...ctx.api, asked, limits, ctx };
}
function fakeWorker(fetch, { failToLoad = false, throws = false, garbled = false } = {}) {
  const made = [];
  class FakeWorker {
    constructor(url) {
      if (throws) throw new Error('blocked by the CSP');
      this.url = url;
      this.ended = false;
      made.push(this);
    }
    terminate() { this.ended = true; }
    postMessage(data) {
      if (failToLoad) return setTimeout(() => this.onerror({ message: 'load failed', preventDefault() {} }));
      if (garbled) return setTimeout(() => this.onmessageerror({ preventDefault() {} })); // a message that cannot be taken in
      const ctx = vm.createContext({ fetch, postMessage: (m) => { const copy = structuredClone(m); setTimeout(() => this.ended || this.onmessage({ data: copy })); } });
      vm.runInContext(workerSource, ctx);
      ctx.onmessage({ data: structuredClone(data) });
    }
  }
  FakeWorker.made = made;
  return FakeWorker;
}

test('getJson reads the week, the row views and a month through the worker, whole; small files stay here', async () => {
  const Worker = fakeWorker(answer(week));
  const p = page({ Worker });
  assert.deepEqual(JSON.parse(JSON.stringify(await p.getJson('board/recent.json'))), week);
  assert.deepEqual((await p.getJson('board/2026-11.json')).incidents.length, 21);
  assert.deepEqual((await p.getJson('board/rows.json')).incidents.length, 21);
  assert.deepEqual(Worker.made.map((w) => [w.url, w.ended]), Array(3).fill(['/json-worker.js', true]));
  assert.deepEqual(p.asked, []); // the page fetched nothing itself
  for (const name of ['status.json', 'board/products.json', 'board/others.json', 'board/epss-rises.json', 'index.json']) await p.getJson(name);
  assert.deepEqual(p.asked, ['/data/status.json', '/data/board/products.json', '/data/board/others.json', '/data/board/epss-rises.json', '/data/index.json']);
});

test('a worker that cannot start, or fails before a word, leaves the read to the page; no Worker reads here', async () => {
  for (const Worker of [fakeWorker(answer(week), { throws: true }), fakeWorker(answer(week), { failToLoad: true }), fakeWorker(answer(week), { garbled: true }), null]) {
    const p = page({ Worker });
    assert.deepEqual(JSON.parse(JSON.stringify(await p.getJson('board/recent.json'))), week);
    assert.deepEqual(p.asked, ['/data/board/recent.json']);
  }
});

test("the worker's failure rejects with its message; the time limit aborts it and ends the worker", async () => {
  await assert.rejects(page({ Worker: fakeWorker(answer('', 503)) }).getJson('board/recent.json'), { message: 'board/recent.json: HTTP 503' });
  const Worker = fakeWorker(() => new Promise(() => {})); // never answers
  const p = page({ Worker });
  const waiting = p.getJson('board/recent.json');
  await new Promise((r) => setTimeout(r, 5));
  p.limits[0](); // the two minutes are up
  await assert.rejects(waiting, { message: 'board/recent.json: no answer in time' });
  assert.equal(Worker.made[0].ended, true);
});

test('an abort where the browser has no AbortSignal.reason still rejects, with an abort error', async () => {
  class OldController { // abort() takes no reason and the signal has none
    signal = Object.assign(new EventTarget(), { aborted: false });
    abort() { this.signal.aborted = true; this.signal.dispatchEvent(new Event('abort')); }
  }
  const p = page({ Worker: fakeWorker(() => new Promise(() => {})), Abort: OldController });
  const waiting = p.getJson('board/recent.json');
  await new Promise((r) => setTimeout(r, 5));
  p.limits[0]();
  await assert.rejects(waiting, { name: 'AbortError' });
});

test('a Japanese page asks the worker for the twins; a page that turns Japanese meanwhile gives them to the rest', async () => {
  const ja = page({ lang: 'ja' });
  assert.deepEqual(JSON.parse(JSON.stringify(await ja.getJson('board/recent.json'))), JSON.parse(JSON.stringify(week), withJapanese));
  const p = page();
  const waiting = p.getJson('board/recent.json');
  await new Promise((r) => setTimeout(r)); // the first slice in
  for (const doc of p.plainDocs) giveJapanese(doc); // setLangHere
  p.ctx.lang = 'ja';
  const doc = await waiting;
  assert.ok(doc.incidents.every((i) => i.summary.ja?.title === i.summary.en.title));
});

test('the CSP lets the page start its worker: no worker-src or child-src, so script-src governs, and it holds self', () => {
  const csp = /Content-Security-Policy:\s*(.+)/.exec(read('web/_headers'))[1];
  assert.doesNotMatch(csp, /worker-src|child-src/);
  assert.match(csp, /script-src 'self'/);
  assert.match(app, /new Worker\('\/json-worker\.js'\)/);
});
