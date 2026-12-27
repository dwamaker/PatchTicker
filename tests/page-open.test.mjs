// A row view opens from its own page file, pages/<slug>.json, not the whole week (web/app.mjs pageOf, wholeCame,
// wholeFor). A missing page or one with no Incident falls back to the week (ensureFull) as before; one request an
// Incident; a newer publish drops what was kept (checkForNew). The functions are taken out of app.mjs's source as it
// stands and run in node:vm over stand-ins.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
import { onBoard, rowShows, slug } from '../web/board.mjs';

const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8').replace(/\r\n/g, '\n'); // a CRLF checkout too
const cut = (head) => app.match(new RegExp(`\\n${head}[\\s\\S]*?\\n\\}\\n`))[0];
const code = ['var pageDocs = new Map();', cut('function pageOf\\(incident\\) \\{'), cut('function wholeCame\\(doc\\) \\{'),
  cut('function wholeFor\\(id\\) \\{'), cut('async function checkForNew\\(\\) \\{')].join('\n');

const light = { id: 'CVE-2026-1000', rows: true, cves: ['CVE-2026-1000'], summary: { at: '2026-12-14T00:00:00Z' }, mentions: [], brief: { text: '' } };
const whole = { id: 'CVE-2026-1000', cves: ['CVE-2026-1000'], summary: { at: '2026-12-14T00:00:00Z', text: 'whole' }, mentions: [], brief: { text: 'b' }, changed: 'x' };
const tick = () => new Promise((r) => setImmediate(r));

function board(files, open = null) {
  const asked = [];
  const calls = [];
  const ctx = {
    incidents: [light], openRow: open, updated: 'u1', fullWeek: null, loadError: null, checking: 0, SLOW_MS: 1,
    document: { hidden: false }, Promise, Date, Math,
    slug, onBoard, rowShows,
    getJson: (name) => { asked.push(name); return name in files ? Promise.resolve(files[name]) : Promise.reject(new Error(`${name}: HTTP 404`)); },
    ensureFull: () => { calls.push('week'); return Promise.resolve(); },
    refreshProducts: () => {}, render: () => calls.push('render'), holdPlace: (f) => { calls.push('holdPlace'); f(); },
    setTimeout: (f) => f(),
  };
  runInNewContext(code, ctx);
  return { ctx, asked, calls };
}

test('opening a row view reads its page file, not the week; the whole Incident replaces the light one', async () => {
  const { ctx, asked, calls } = board({ 'pages/CVE-2026-1000.json': whole }, 'CVE-2026-1000');
  await ctx.wholeFor('CVE-2026-1000');
  assert.deepEqual(asked, ['pages/CVE-2026-1000.json']);
  assert.ok(!calls.includes('week'));
  assert.equal(ctx.incidents[0], whole);
  assert.deepEqual(calls, ['holdPlace', 'render'], 'the open row is drawn again from it, the window held');
});

test('a late answer for a closed row is kept and draws nothing', async () => {
  const { ctx, calls } = board({ 'pages/CVE-2026-1000.json': whole });
  await ctx.pageOf(light);
  assert.equal(ctx.incidents[0], whole);
  assert.equal(ctx.pageDocs.get(light.id), whole);
  assert.deepEqual(calls, []);
});

test('a missing page, or a moved one with no Incident, falls back to the week', async () => {
  for (const files of [{}, { 'pages/CVE-2026-1000.json': { id: 'CVE-2026-1000', moved_to: 'CVE-2026-2', moved_to_id: 'CVE-2026-2' } }]) {
    const { ctx, calls } = board(files, 'CVE-2026-1000');
    await ctx.wholeFor('CVE-2026-1000');
    assert.deepEqual(calls, ['week']);
    assert.equal(ctx.incidents[0], light);
    assert.equal(ctx.pageDocs.get(light.id), null, 'the miss is kept: not asked again on every hover');
  }
  const { ctx, asked, calls } = board({});
  assert.equal(ctx.pageOf({ ...light, summary: undefined }), null, 'no Summary, no page');
  await ctx.wholeFor('nothing-here');
  assert.deepEqual([asked, calls], [[], []]);
});

test('one request an Incident, never repeated while one is under way', async () => {
  const { ctx, asked } = board({ 'pages/CVE-2026-1000.json': whole });
  const first = ctx.pageOf(light);
  assert.equal(ctx.pageOf(light), first);
  await first;
  ctx.pageOf(light);
  await tick();
  assert.equal(asked.length, 1);
});

test('a newer status drops what was kept, and an answer asked before it is not kept', async () => {
  let answer;
  const { ctx, asked } = board({ 'pages/CVE-2026-1000.json': new Promise((r) => { answer = r; }), 'status.json': { updated: 'u2' } });
  const late = ctx.pageOf(light); // under way when the newer status comes
  await ctx.checkForNew(); // the week read after it fails (no board/rows.json here): the check ends in its catch
  answer(whole);
  await late;
  await tick();
  assert.equal(ctx.pageDocs.size, 0);
  assert.equal(ctx.incidents[0], light, 'the answer of the last publish replaces nothing');
  ctx.pageOf(light);
  await tick();
  assert.equal(asked.filter((n) => n.startsWith('pages/')).length, 2, 'asked again after the drop');
});
