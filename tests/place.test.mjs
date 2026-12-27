// The Board's last place in this tab (web/app.mjs SAVED_PLACE): saved on pagehide, brought back on a reload or
// back/forward. Both pieces are taken out of app.mjs's source as they stand and run in node:vm over stand-in sets and
// storage (as tests/voices.test.mjs runs its row code); the scroll and the draw around them need a browser.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';

const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8').replace(/\r\n/g, '\n'); // a CRLF checkout too
const saveCode = app.match(/\naddEventListener\('pagehide', \(\) => \{\n[\s\S]*?\n\}\);\n/)[0];
const restoreCode = app.match(/\n {4}if \(place\) \{\n[\s\S]*?\n {4}\}\n/)[0];

function save(state) {
  const kept = {};
  let handler;
  runInNewContext(saveCode, { addEventListener: (type, f) => { if (type === 'pagehide') handler = f; },
    sessionStorage: { setItem: (k, v) => { kept[k] = v; } }, SAVED_PLACE: 'vr-place', scrollY: 1800, shown: 200, pinAll: false, olderSince: '', dayCounts: null, ...state });
  handler();
  return kept['vr-place'];
}
async function restore(saved) {
  const ctx = { place: JSON.parse(saved), PAGE: 100, shown: 100, pinAll: false, olderMonths: [], openRow: null, easyRows: new Set(), openFolds: new Set() };
  await runInNewContext(`(async () => {${restoreCode}})()`, ctx);
  return ctx;
}

// The rows shown in 쉬운 설명 come back with the open row. One row open at a time: the one open row is saved, a
// Highlight's list copy by its own key.
test('a reload brings back the one open row and the rows in 쉬운 설명', async () => {
  const saved = save({ openRow: 'list:CVE-2026-2', easyRows: new Set(['CVE-2026-2']), openFolds: new Set(['openbsd']) });
  assert.deepEqual(JSON.parse(saved).open, ['list:CVE-2026-2']);
  const back = await restore(saved);
  assert.equal(back.openRow, 'list:CVE-2026-2');
  assert.deepEqual([...back.easyRows], ['CVE-2026-2']);
  assert.deepEqual([...back.openFolds], ['openbsd']);
  assert.equal(back.shown, 200);
  const none = await restore(save({ openRow: null, easyRows: new Set(), openFolds: new Set() }));
  assert.equal(none.openRow, null);
});

// A place saved while several rows could be open (before 12-13) brings back one: the first it names (which was nearest
// the saved scroll cannot be told before the rows are drawn).
test('a place saved with several open rows brings back the first of them only', async () => {
  const back = await restore(JSON.stringify({ y: 1800, shown: 100, open: ['CVE-2026-1', 'list:CVE-2026-2', 'CVE-2026-3'], easy: ['CVE-2026-3'], folds: [] }));
  assert.equal(back.openRow, 'CVE-2026-1');
  assert.deepEqual([...back.easyRows], ['CVE-2026-3']);
});

test('a place saved before the 쉬운 설명 rows were kept brings back no 쉬운 설명 row', async () => {
  const back = await restore(JSON.stringify({ y: 0, shown: 100, open: ['CVE-2026-1'], folds: [] }));
  assert.equal(back.openRow, 'CVE-2026-1');
  assert.deepEqual([...back.easyRows], []);
});

// Back from a search or a filter stood where the results had been scrolled. The step a push leaves keeps its place
// (y, shown) in history.state, and popstate brings it back. saveFilter and the popstate listener run here as they
// stand over a stand-in history; what the window shows (view transition, rows under the place) needs a browser.
const saveFilterCode = app.match(/\nfunction saveFilter\([\s\S]*?\n\}\n/)[0];
const popCode = app.match(/\naddEventListener\('popstate', \(event\) => \{\n[\s\S]*?\n\}\);\n/)[0];
const typedCode = app.match(/\nlet typedSave = 0;\n[\s\S]*?\nfunction flushSave\([\s\S]*?\n\}\n/)[0];
function board() {
  const ctx = { PAGE: 100, shown: 100, scrollY: 0, filter: { query: '' }, SAVED: 'vr-filter', scrolled: [], letGo: () => { ctx.let += 1; }, let: 0 };
  const location = { hash: '', pathname: '/', search: '' };
  const steps = [{ state: null, url: '/' }];
  let at = 0;
  const go = (url) => { location.hash = url.startsWith('#') ? url : ''; };
  const history = {
    get state() { return steps[at].state; },
    replaceState(state, _, url = steps[at].url) { steps[at] = { state: structuredClone(state), url }; go(url); },
    pushState(state, _, url) { steps.splice(at + 1, Infinity, { state: structuredClone(state), url }); at += 1; go(url); },
  };
  let pop;
  Object.assign(ctx, { location, history, store: () => {}, filterToQuery: (f) => (f.query ? `q=${f.query}` : ''),
    filterFromQuery: (q) => ({ query: new URLSearchParams(q).get('q') || '' }), $: () => ({ value: '', hidden: true }),
    boardTransition: (change) => change(), render: () => {}, filterPanel: () => {}, scrollTo: (o) => ctx.scrolled.push({ ...o }),
    addEventListener: (type, f) => { if (type === 'popstate') pop = f; } });
  ctx.timers = [];
  Object.assign(ctx, { setTimeout: (f) => ctx.timers.push(f), clearTimeout: () => { ctx.timers.length = 0; } });
  runInNewContext(`${saveFilterCode}\n${typedCode}\n${popCode}\nObject.assign(globalThis, { saveFilter, saveTyped, flushSave });`, ctx);
  const travel = (by) => { at += by; go(steps[at].url); pop({ state: steps[at].state }); };
  return Object.assign(ctx, { back: () => travel(-1), forward: () => travel(1) });
}

test('Back returns to where the step was left, its rows as deep as then; a step with no place keeps the window', () => {
  const b = board();
  Object.assign(b, { scrollY: 1800, shown: 300 });
  b.filter = { query: 'chrome' };
  b.saveFilter(true); // update(): a new search is a new step
  b.shown = b.PAGE;
  Object.assign(b, { scrollY: 200 });
  b.back();
  assert.deepEqual(b.scrolled, [{ top: 1800, behavior: 'instant' }]);
  assert.equal(b.shown, 300);
  assert.equal(b.let, 1); // no row held over the place
  assert.equal(b.location.hash, '');
  b.forward(); // the step a Back left has no place: as before, the window stays and the first rows are drawn
  assert.equal(b.scrolled.length, 1);
  assert.equal(b.shown, 100);
  assert.equal(b.location.hash, '#q=chrome');
});

test('a rewrite of the same address keeps the step\'s place; a rewrite to another address drops it', () => {
  const b = board();
  b.scrollY = 900;
  b.filter = { query: 'chrome' };
  b.saveFilter(true);
  b.back(); // at the first step again, its place in its state
  b.saveFilter(); // the load's and a link's rewrite: same address
  assert.deepEqual(b.history.state, { y: 900, shown: 100 });
  b.filter = { query: 'x' };
  b.saveFilter(); // typing: the step now holds other rows
  assert.equal(b.history.state, null);
});

test('update() saves the filter before it resets the rows drawn, so the step it leaves keeps how deep they were', () => {
  assert.match(app, /\n {2}else saveFilter\(push\);[^\n]*\n {2}shown = PAGE;\n/);
});

test('typing writes the address once the keys pause or something comes next, not at every key; Back drops the write', () => {
  const b = board();
  let writes = 0;
  const replace = b.history.replaceState;
  b.history.replaceState = (...args) => { writes += 1; replace(...args); };
  for (const query of ['c', 'ch', 'chr']) {
    b.filter = { query };
    b.saveTyped();
  }
  assert.equal(writes, 0);
  assert.equal(b.timers.length, 1); // one write waits for the pause
  b.flushSave(); // another change, a language's page, pagehide
  assert.equal(writes, 1);
  assert.equal(b.location.hash, '#q=chr');
  b.flushSave();
  assert.equal(writes, 1); // nothing was waiting
  b.filter = { query: 'x' };
  b.saveFilter(true); // a new step
  b.saveTyped();
  b.back(); // popstate: the step left had its words; the timer goes
  assert.equal(b.timers.length, 0);
});

test('a browser that refuses replaceState (too many calls) does not stop the redraw that saves the filter', () => {
  const b = board();
  b.history.replaceState = () => { throw new DOMException('Too many calls', 'SecurityError'); };
  b.filter = { query: 'x' };
  assert.doesNotThrow(() => b.saveFilter());
});
