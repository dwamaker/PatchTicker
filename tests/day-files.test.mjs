// index.json's `days`, the day files board/days/<day>.json and board/rows.json's `through` (web/app.mjs loadWeekDays,
// mergeHeld). Without `days` or `through` everything reads as before. The functions are taken out of app.mjs's source
// as it stands and run in node:vm over small stand-in files.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
import { mergeIncidents, onBoard } from '../web/board.mjs';

const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8').replace(/\r\n/g, '\n'); // a CRLF checkout too
const cut = (head) => app.match(new RegExp(`\\n${head}[\\s\\S]*?\\n\\}\\n`))[0];
const inc = (id, day, extra = {}) => ({ id, cves: [id], first_seen: `${day}T01:00:00Z`, mentions: [], ...extra });

export function boardWith(files, held = [], counts = {}) {
  const asked = [];
  const calls = [];
  const ctx = {
    incidents: held, dayCounts: counts, weekSince: '2026-12-08T00:00:00Z', weekRest: null, Promise, Date, onBoard, mergeIncidents,
    getJson: (name) => { asked.push(name); return name in files ? Promise.resolve(files[name]) : Promise.reject(new Error(`${name}: HTTP 404`)); },
    ensureFull: (force) => { calls.push(`week:${force}`); return Promise.resolve(); },
    refreshProducts: () => {}, render: () => calls.push('render'), holdPlace: (f) => { calls.push('holdPlace'); f(); },
    setTimeout: (f) => f(),
  };
  runInNewContext([cut('function loadWeekDays\\(through, refresh = false\\) \\{'), cut('function mergeHeld\\(list\\) \\{')].join('\n'), ctx);
  return { ctx, asked, calls };
}

test('rows.json with `through`: the week\'s older listed days are read after the first paint and join the list', async () => {
  const whole = inc('CVE-2026-1', '2026-12-09', { summary: { at: 'x' } });
  const { ctx, asked, calls } = boardWith({
    'board/days/2026-12-09.json': { incidents: [{ ...whole, rows: true }, inc('CVE-2026-2', '2026-12-09')] },
    'board/days/2026-12-10.json': { incidents: [inc('CVE-2026-3', '2026-12-10', { rows: true })] },
  }, [whole, inc('CVE-2026-9', '2026-12-13')], { '2026-12-07': 4, '2026-12-09': 2, '2026-12-10': 1, '2026-12-12': 5, '2026-12-13': 1 });
  ctx.loadWeekDays('2026-12-12');
  await ctx.weekRest;
  assert.deepEqual(asked.sort(), ['board/days/2026-12-09.json', 'board/days/2026-12-10.json'], 'not before the week, nor from `through` on');
  assert.equal(ctx.incidents.find((i) => i.id === 'CVE-2026-1'), whole, 'a whole Incident is never replaced by a row view');
  assert.deepEqual([...ctx.incidents.map((i) => i.id)].sort(), ['CVE-2026-1', 'CVE-2026-2', 'CVE-2026-3', 'CVE-2026-9']);
  assert.deepEqual(calls, ['holdPlace', 'render'], 'one redraw, the window held');
  assert.equal(ctx.weekRest, null);
});

test('a day file that fails: the whole week, as before', async () => {
  const { ctx, calls } = boardWith({ 'board/days/2026-12-09.json': { incidents: [] } }, [], { '2026-12-09': 1, '2026-12-10': 1 });
  ctx.loadWeekDays('2026-12-12');
  await ctx.weekRest;
  assert.deepEqual(calls, ['week:true']);
});

test('no day before `through`: nothing asked', () => {
  const { ctx, asked } = boardWith({}, [], { '2026-12-12': 3 });
  ctx.loadWeekDays('2026-12-12');
  assert.deepEqual([asked, ctx.weekRest], [[], null]);
});

test('no `days` or no `through`: the first load and a refresh read as before', () => {
  assert.match(app, /if \(!loadError && dayCounts && through\) loadWeekDays\(through\);/);
  assert.match(app, /dayCounts = index\.days && typeof index\.days === 'object' \? index\.days : null;/);
  // a refresh's rows.json with `through` is not the whole week: the older days held are not dropped
  assert.match(app, /mergeIncidents\(incidents, recent\.incidents\.filter\(onBoard\), !recent\.through && !recent\.incidents\.some\(\(i\) => i\.rows\), recent\.since\)/);
});

test('a refresh reads the week\'s days again and merges them as rows.json: a changed row view replaces a whole Incident', async () => {
  const whole = inc('CVE-2026-1', '2026-12-09', { summary: { at: 'a' } });
  const kept = inc('CVE-2026-2', '2026-12-09', { summary: { at: 'a' } });
  const { ctx } = boardWith({ 'board/days/2026-12-09.json': { incidents: [{ ...whole, rows: true, kev: true }, { ...kept, rows: true }] } },
    [whole, kept], { '2026-12-09': 2 });
  ctx.loadWeekDays('2026-12-12', true);
  await ctx.weekRest;
  assert.equal(ctx.incidents.find((i) => i.id === 'CVE-2026-1').kev, true, 'a new KEV listing shows');
  assert.equal(ctx.incidents.find((i) => i.id === 'CVE-2026-2'), kept, 'unchanged: the whole Incident stays');
  assert.match(app, /if \(dayCounts && recent\.through\) loadWeekDays\(recent\.through, true\);/, 'checkForNew asks it');
});

test('the first day\'s file holds the whole UTC day: what came before the week\'s start is left out', async () => {
  const { ctx } = boardWith({ 'board/days/2026-12-08.json': { incidents: [
    { ...inc('CVE-2026-5', '2026-12-08'), first_seen: '2026-12-07T23:59:59Z' }, { ...inc('CVE-2026-6', '2026-12-08'), first_seen: '2026-12-08T00:00:00Z' },
    { ...inc('CVE-2026-7', '2026-12-08'), first_seen: '2026-12-08T00:00:00Z' }].map((i) => ({ ...i, first_seen: i.id === 'CVE-2026-5' ? '2026-12-07T23:00:00Z' : '2026-12-08T03:00:00Z' })) } },
  [], { '2026-12-08': 3 });
  ctx.weekSince = '2026-12-08T02:00:00Z';
  ctx.loadWeekDays('2026-12-12');
  await ctx.weekRest;
  assert.deepEqual([...ctx.incidents.map((i) => i.id)].sort(), ['CVE-2026-6', 'CVE-2026-7']);
});

// The search (ensureSearch, searchWaits) over the search-text files.
import { filterBoard, useSearchTexts } from '../web/board.mjs';
function searching(files, held, counts) {
  const asked = [];
  const calls = [];
  const ctx = {
    incidents: held, dayCounts: counts, weekRest: null, fullWeek: null, filter: { query: 'sshole' }, Promise, useSearchTexts,
    getJson: (name) => { asked.push(name); return name in files ? Promise.resolve(files[name]) : Promise.reject(new Error(`${name}: HTTP 404`)); },
    ensureFull: (force) => { calls.push(`week:${force}`); return Promise.resolve(); },
    partial: () => held.some((i) => i.rows),
    render: () => calls.push('render'), holdPlace: (f) => { calls.push('holdPlace'); f(); }, setTimeout: (f) => f(),
  };
  runInNewContext(['var textDays = new Map();', cut('function ensureSearch\\(retry = false\\) \\{'),
    app.match(/\nconst searchWaits = [^\n]*\n/)[0].replace('const ', 'var ')].join('\n'), ctx);
  return { ctx, asked, calls };
}

test('a search reads the held days\' search texts, once a day, not the week, and is drawn again when they land', async () => {
  const row = inc('CVE-2026-31', '2026-12-13', { rows: true, products: [] });
  const { ctx, asked, calls } = searching({ 'board/days/2026-12-13.search.json': { texts: { 'CVE-2026-31': 'The SSHole flaw' } } }, [row], { '2026-12-13': 1 });
  const first = ctx.ensureSearch();
  assert.equal(ctx.searchWaits(), true, 'unanswered while the texts come');
  ctx.ensureSearch();
  await first;
  assert.deepEqual(asked, ['board/days/2026-12-13.search.json']);
  assert.deepEqual(calls, ['holdPlace', 'render']);
  assert.equal(ctx.searchWaits(), false);
  assert.deepEqual(filterBoard([row], [], 'sshole').list.map((i) => i.id), ['CVE-2026-31'], 'found by its file text, any case');
  ctx.ensureSearch();
  assert.equal(asked.length, 1, 'a day is asked once');
});

// A CVE pasted into the field, or a #q= link, kept the whole list for up to a minute. The list drawn while the texts
// came (applied: no search yet) was kept as the answer and given again once they were there.
test('the list drawn while the search texts come is not the answer once they are there', async () => {
  const rows = [inc('CVE-2026-32', '2026-12-13', { rows: true, products: [] }), inc('CVE-2026-33', '2026-12-13', { rows: true, products: [] })];
  const { ctx } = searching({ 'board/days/2026-12-13.search.json': { texts: { 'CVE-2026-32': 'The SSHole flaw', 'CVE-2026-33': 'Another' } } }, rows, { '2026-12-13': 2 });
  Object.assign(ctx, { filter: { query: 'sshole', picks: [] }, filterBoard, Date: { now: () => 0 } });
  runInNewContext(['var lastBoard = {};', ...['applied', 'board'].map((n) => app.match(new RegExp(`\\nconst ${n} = [^\\n]*\\n`))[0].replace('const ', 'var ')),
    cut('function filtered\\(\\) \\{')].join('\n'), ctx);
  const landed = ctx.ensureSearch();
  assert.equal(ctx.filtered().list.length, 2, 'the whole list while the search waits');
  await landed;
  const answer = ctx.filtered();
  assert.deepEqual(answer.list.map((i) => i.id), ['CVE-2026-32']);
  assert.equal(ctx.filtered(), answer, 'the same question again is not worked out again');
});

test('a missing search file: the whole week once, not asked again until the visitor asks', async () => {
  const row = inc('CVE-2026-41', '2026-12-13', { rows: true, products: [] });
  const { ctx, asked, calls } = searching({}, [row], { '2026-12-13': 1 });
  await ctx.ensureSearch();
  ctx.ensureSearch();
  assert.deepEqual(calls, ['week:true']);
  assert.equal(asked.length, 1);
  ctx.ensureSearch(true); // the focus or a key
  assert.equal(asked.length, 2);
});

test('no `days`, or a row view of a day not listed: the week, as before', () => {
  const row = inc('CVE-2026-51', '2026-12-13', { rows: true });
  const none = searching({}, [row], null);
  none.ctx.ensureSearch();
  assert.deepEqual([none.calls, none.asked], [['week:undefined'], []]);
  assert.equal(none.ctx.searchWaits(), true, 'without `days` a held row view keeps the search waiting, as before');
  const unlisted = searching({}, [row], { '2026-12-12': 1 });
  unlisted.ctx.ensureSearch();
  assert.deepEqual(unlisted.calls, ['week:undefined']);
});

test('a newer status drops the week\'s search texts, never an older day\'s', () => {
  assert.match(app, /for \(const day of textDays\.keys\(\)\) if \(day >= weekSince\.slice\(0, 10\)\) textDays\.delete\(day\);/);
});

// The Board's own functions together (the search, the older days, the whole week, a refresh), each file answered by hand:
// the search is drawn once it can be answered, by the redraw that was coming anyway. render: its own first step (ask for
// the texts), then what it would show: { q: the search in force, ids: the list }, and its lines on an open filter panel.
// settled: main()'s own line before a reload's place or a link is brought into view. empty: what stands under no rows.
const line = (start) => app.match(new RegExp(`\\n(${start}[^\\n]*)\\n`))[1].replace(/^const /, 'var ');
function live(held, counts, query = 'sshole') {
  const asked = [];
  const draws = [];
  const open = [];
  let due = 0; // redraws in a task of their own, not run yet
  const ctx = {
    incidents: held, dayCounts: counts, weekSince: '2026-12-08T00:00:00Z', weekRest: null, fullWeek: null, fullFailed: false, updated: 'u1', loadError: null,
    filter: { query, picks: [] }, lastBoard: {}, checking: 0, SLOW_MS: 1, openRow: null, scrollY: 0, seenProducts: [], total: null, paused: false, lastCount: null,
    shownList: [], fresh: new Set(), pageDocs: new Map(), textDays: new Map(), document: { hidden: false, documentElement: { dataset: {} } }, onBoard, mergeIncidents, filterBoard, useSearchTexts,
    getJson: (name) => { asked.push(name); return new Promise((resolve, reject) => open.push({ name, resolve, reject })); },
    refreshProducts: () => {}, showStatus: () => {}, takeRises: () => {}, holdPlace: (f) => f(), boardTransition: async (f) => f(), setTimeout: (f) => { due++; setTimeout(() => { due--; f(); }); },
    panel: { hidden: true }, $: () => ctx.panel, place: { y: 900 }, linked: false, counts: [], countDraft: (opening) => ctx.counts.push([ctx.boardCount(ctx.filter), Boolean(opening)]), waited: false,
    lang: 'ko', TEXT: { ko: { noneForQuery: (q) => `none: ${q}`, clearSearch: 'clear', loadError: 'load error' } }, olderMonths: [], NO_FILTER: {}, EMPTY_SEARCH: '', EMPTY_FILTER: '',
    pickNames: () => [], panelCount: () => 0, activeFilters: () => 1, reach: () => '', sinceStillTrue: () => false, keepIds: () => [], para: (cls, text) => text, clearButton: (text) => text,
    el: () => ({ kids: [], setAttribute() {}, append(...k) { this.kids.push(...k); }, get childElementCount() { return this.kids.length; } }), errorBanner: () => 'load error',
    drew: () => { const { list } = ctx.filtered(); draws.push({ q: ctx.applied(), ids: [...list.map((i) => i.id)].sort() }); },
  };
  runInNewContext([...['const partial = ', 'const searchWaits = ', 'const applied = ', 'const board = ', 'const boardCount = '].map(line),
    app.match(/\nconst textMissing = [\s\S]*?\n\}\);\n/)?.[0].replace('const ', 'var ') || '',
    app.match(/\nasync function searchCame[\s\S]*?\n\}\n/)?.[0] || '', cut('function emptyState\\(\\) \\{'),
    `async function settled() { ${line('  if \\(filter\\.query \\|\\| document\\.activeElement')} }`,
    ...['function ensureFull\\(force = false\\) \\{', 'function loadWeekDays\\(through, refresh = false\\) \\{', 'function mergeHeld\\(list\\) \\{',
      'function ensureSearch\\(retry = false\\) \\{', 'function filtered\\(\\) \\{', 'async function checkForNew\\(\\) \\{'].map(cut),
    `function render() { ${line('  if \\(filter\\.query && !fullFailed\\) ensureSearch')}
      ${line('  const waiting = filter\\.query && !applied\\(\\);')}
      ${app.match(/\n( {2}if \(waited [^\n]*\n {2}waited = [^\n]*)\n/)?.[1] || ''}
      drew(); }`].join('\n'), ctx);
  const rest = async () => { for (let quiet = 0; quiet < 2; quiet = due ? 0 : quiet + 1) await new Promise((r) => setImmediate(r)); }; // no fixed time: a busy machine outran it
  const take = (name, last) => { // the oldest request of that name, or the last
    const at = open[last ? 'findLastIndex' : 'findIndex']((o) => o.name === name);
    assert.ok(at >= 0, `${name} is asked`);
    return open.splice(at, 1)[0];
  };
  return { ctx, asked, draws, rest,
    land: (name, doc, last = false) => { take(name, last).resolve(doc); return rest(); },
    fail: (name) => { take(name).reject(new Error(`${name}: HTTP 404`)); return rest(); } };
}
const light = (id, day) => inc(id, day, { rows: true, products: [] });
const full = (id, day, title) => inc(id, day, { products: [], brief: { text: '' }, mentions: [{ title, url: 'https://example.org/a', source: 'x' }] });

// 12-26: /#q=CVE-2026-159388 on a slow data server kept the whole list for good, with no answer line: the last redraw came
// while its own fetch still counted as under way (searchWaits), and nothing drew the search after it.
test('a link\'s search while the older days come: the redraw that brings them answers it, no redraw more', async () => {
  const b = live([light('CVE-2026-71', '2026-12-13'), light('CVE-2026-72', '2026-12-13')], { '2026-12-09': 1, '2026-12-13': 2 });
  b.ctx.render(); // the load
  b.ctx.loadWeekDays('2026-12-12');
  await b.land('board/days/2026-12-13.search.json', { texts: { 'CVE-2026-71': 'The SSHole flaw', 'CVE-2026-72': 'Another' } });
  assert.equal(b.draws.at(-1).q, '', 'the older days are still coming');
  await b.land('board/days/2026-12-09.json', { incidents: [full('CVE-2026-73', '2026-12-09', 'SSHole again')] });
  assert.deepEqual(b.draws.at(-1), { q: 'sshole', ids: ['CVE-2026-71', 'CVE-2026-73'] });
  assert.equal(b.draws.length, 3, 'the load, the texts, the older days');
  assert.equal(b.ctx.weekRest, null);
});

test('a link\'s search while the older days come as row views: answered once their texts are there too', async () => {
  const b = live([light('CVE-2026-74', '2026-12-13')], { '2026-12-09': 1, '2026-12-13': 1 });
  b.ctx.render();
  b.ctx.loadWeekDays('2026-12-12');
  await b.land('board/days/2026-12-13.search.json', { texts: { 'CVE-2026-74': 'Another' } });
  await b.land('board/days/2026-12-09.json', { incidents: [light('CVE-2026-75', '2026-12-09')] });
  assert.equal(b.draws.at(-1).q, '', 'never answered without the new days\' texts');
  await b.land('board/days/2026-12-09.search.json', { texts: { 'CVE-2026-75': 'The SSHole flaw' } });
  assert.deepEqual(b.draws.at(-1), { q: 'sshole', ids: ['CVE-2026-75'] });
  assert.equal(b.draws.length, 4);
});

test('a missing search file: the whole week\'s own redraw answers the search', async () => {
  const b = live([light('CVE-2026-76', '2026-12-13'), light('CVE-2026-77', '2026-12-13')], { '2026-12-13': 2 });
  b.ctx.render();
  await b.fail('board/days/2026-12-13.search.json');
  assert.equal(b.draws.length, 1);
  await b.land('board/recent.json', { since: '2026-12-08T00:00:00Z', incidents: [full('CVE-2026-76', '2026-12-13', 'SSHole'), full('CVE-2026-77', '2026-12-13', 'Another')] });
  assert.deepEqual(b.draws.at(-1), { q: 'sshole', ids: ['CVE-2026-76'] });
  assert.equal(b.draws.length, 2, 'the load, the week');
  assert.equal(b.ctx.fullWeek, null);
});

test('a day file that fails: the whole week\'s own redraw answers the search, and a link still waits for it', async () => {
  const b = live([light('CVE-2026-78', '2026-12-13')], { '2026-12-09': 1, '2026-12-13': 1 });
  b.ctx.render();
  b.ctx.loadWeekDays('2026-12-12');
  await b.land('board/days/2026-12-13.search.json', { texts: { 'CVE-2026-78': 'Another' } });
  await b.fail('board/days/2026-12-09.json');
  assert.ok(b.ctx.weekRest, 'openLinked waits on it until the week is drawn');
  assert.equal(b.ctx.searchWaits(), true);
  await b.land('board/recent.json', { since: '2026-12-08T00:00:00Z', incidents: [full('CVE-2026-78', '2026-12-13', 'Another'), full('CVE-2026-79', '2026-12-09', 'SSHole')] });
  assert.deepEqual(b.draws.at(-1), { q: 'sshole', ids: ['CVE-2026-79'] });
  assert.equal(b.draws.length, 3, 'the load, the texts, the week');
  assert.equal(b.ctx.weekRest, null);
});

test('the whole week drawn while the older days still come: they answer the search, not the week', async () => {
  const b = live([light('CVE-2026-80', '2026-12-13')], { '2026-12-09': 1, '2026-12-13': 1 });
  b.ctx.render();
  b.ctx.loadWeekDays('2026-12-12');
  await b.fail('board/days/2026-12-13.search.json');
  await b.land('board/recent.json', { since: '2026-12-08T00:00:00Z', incidents: [full('CVE-2026-80', '2026-12-13', 'SSHole')] });
  assert.equal(b.draws.at(-1).q, '');
  await b.land('board/days/2026-12-09.json', { incidents: [] });
  assert.deepEqual(b.draws.at(-1), { q: 'sshole', ids: ['CVE-2026-80'] });
  assert.equal(b.draws.length, 3);
});

test('a row view of a day not listed: the week is asked once, its redraw answers and does not ask again', async () => {
  const b = live([light('CVE-2026-81', '2026-12-01')], { '2026-12-13': 1 }); // older than the week: no week holds it
  b.ctx.render();
  await b.land('board/recent.json', { since: '2026-12-08T00:00:00Z', incidents: [full('CVE-2026-82', '2026-12-13', 'SSHole')] });
  assert.deepEqual(b.draws.at(-1), { q: 'sshole', ids: ['CVE-2026-82'] });
  assert.equal(b.asked.filter((n) => n === 'board/recent.json').length, 1);
  assert.equal(b.draws.length, 2);
});

test('no search on: the older days and the whole week are one redraw each, the search texts none', async () => {
  const b = live([light('CVE-2026-83', '2026-12-13')], { '2026-12-09': 1, '2026-12-13': 1 }, '');
  b.ctx.render();
  b.ctx.loadWeekDays('2026-12-12');
  await b.land('board/days/2026-12-09.json', { incidents: [light('CVE-2026-84', '2026-12-09')] });
  assert.equal(b.draws.length, 2);
  b.ctx.ensureSearch(true); // the field takes the focus
  await b.land('board/days/2026-12-13.search.json', { texts: {} });
  await b.land('board/days/2026-12-09.search.json', { texts: {} });
  assert.equal(b.draws.length, 2);
  b.ctx.ensureFull(); // a row view opens
  await b.land('board/recent.json', { since: '2026-12-08T00:00:00Z', incidents: [full('CVE-2026-83', '2026-12-13', 'a')] });
  assert.equal(b.draws.length, 3);
});

// A refresh (checkForNew) that finds a newer publish while the last one's texts are still on their way.
async function refreshed(id, query) {
  const b = live([light(id, '2026-12-13')], { '2026-12-13': 1 }, query);
  b.ctx.ensureSearch(true); // the last publish's texts, on their way
  b.ctx.checkForNew();
  await b.land('status.json', { updated: 'u2' });
  const next = { since: '2026-12-08T00:00:00Z', status: { updated: 'u2' }, incidents: [light(id, '2026-12-13')] };
  return { ...b, next, week: async (doc = next) => {
    for (const name of ['board/products.json', 'board/epss-rises.json', 'index.json']) await b.fail(name);
    await b.land(query ? 'board/recent.json' : 'board/rows.json', doc);
  } };
}

test('a refresh while search texts come: the dropped ones neither register nor count as the new ones', async () => {
  const b = await refreshed('CVE-2026-85', 'sshole');
  await b.week();
  const texts = 'board/days/2026-12-13.search.json';
  assert.equal(b.asked.filter((n) => n === texts).length, 2, 'the refresh\'s redraw asks the new publish\'s');
  await b.land(texts, { texts: { 'CVE-2026-85': 'The SSHole flaw' } }); // the last publish's
  assert.equal(b.ctx.searchWaits(), true, 'the new ones are still coming');
  assert.ok(b.draws.every((d) => d.q === ''), 'not answered from the last publish');
  await b.land(texts, { texts: { 'CVE-2026-85': 'Another' } });
  assert.deepEqual(b.draws.at(-1), { q: 'sshole', ids: [] });
});

test('a refresh while search texts come: the new ones first, then the dropped ones: the new ones stand', async () => {
  const b = live([light('CVE-2026-86', '2026-12-13')], { '2026-12-13': 1 });
  const old = b.ctx.ensureSearch();
  b.ctx.textDays.delete('2026-12-13'); // checkForNew
  b.ctx.ensureSearch();
  const texts = 'board/days/2026-12-13.search.json';
  await b.land(texts, { texts: { 'CVE-2026-86': 'The SSHole flaw' } }, true); // the second request answers first
  await b.land(texts, { texts: { 'CVE-2026-86': 'Another' } });
  await old;
  // asked past filtered()'s kept answer, which hides it until the next minute
  assert.deepEqual(filterBoard(b.ctx.incidents, [], 'sshole').list.map((i) => i.id), ['CVE-2026-86']);
});

test('a refresh while search texts come: a dropped one that fails does not ask the whole week or stop the new one', async () => {
  const b = await refreshed('CVE-2026-87', 'sshole');
  await b.week();
  const texts = 'board/days/2026-12-13.search.json';
  const weeks = b.asked.filter((n) => n === 'board/recent.json').length;
  await b.fail(texts);
  assert.equal(b.asked.filter((n) => n === 'board/recent.json').length, weeks);
  assert.equal(b.ctx.searchWaits(), true);
  await b.land(texts, { texts: { 'CVE-2026-87': 'The SSHole flaw' } });
  assert.deepEqual(b.draws.at(-1), { q: 'sshole', ids: ['CVE-2026-87'] });
});

test('a refresh that drops the texts on their way, then fails itself: they are asked again and the search is answered', async () => {
  const b = await refreshed('CVE-2026-88', 'sshole');
  await b.fail('board/recent.json');
  const texts = 'board/days/2026-12-13.search.json';
  await b.land(texts, { texts: { 'CVE-2026-88': 'Another' } });
  assert.equal(b.asked.filter((n) => n === texts).length, 2);
  await b.land(texts, { texts: { 'CVE-2026-88': 'The SSHole flaw' } });
  assert.deepEqual(b.draws.at(-1), { q: 'sshole', ids: ['CVE-2026-88'] });
});

test('a refresh while search texts come, no search on: the refresh\'s redraw only', async () => {
  const b = await refreshed('CVE-2026-89', '');
  await b.week();
  assert.equal(b.draws.length, 1);
  await b.land('board/days/2026-12-13.search.json', { texts: { 'CVE-2026-89': 'The SSHole flaw' } });
  assert.equal(b.draws.length, 1);
  assert.equal(b.ctx.textDays.has('2026-12-13'), false, 'the next focus or key asks the new publish\'s');
});

test('a row view is found by its CVE IDs with no search file, as a whole Incident is; nothing else reads them', () => {
  const row = { ...light('CVE-2026-90', '2026-12-13'), cves: ['CVE-2026-90', 'CVE-2026-91'], products: [{ id: 'name:macos', name: 'macOS' }] };
  const other = light('CVE-2026-92', '2026-12-13');
  const found = (query, picks = []) => filterBoard([row, other], picks, query);
  assert.deepEqual(found('cve-2026-91').list, [row]);
  assert.deepEqual(found('CVE-2026-90', ['name:macos']).list, [row]);
  assert.deepEqual(found('CVE-2026-92', ['name:macos']).list, [], 'a pick still narrows');
  assert.deepEqual([found('맥').list, found('맥').inText, found('CVE-2026-90').inText], [[row], false, false], 'an alias is still a Product name\'s');
});

const none = (b) => JSON.stringify(b.ctx.emptyState());
test('an older day whose search file failed and whose rows no week holds: "none" is never said for certain', async () => {
  const b = live([light('CVE-2026-93', '2026-12-01')], { '2026-12-01': 1 }, 'sshole');
  b.ctx.render();
  await b.fail('board/days/2026-12-01.search.json');
  await b.land('board/recent.json', { since: '2026-12-08T00:00:00Z', incidents: [] });
  assert.deepEqual(b.draws.at(-1), { q: 'sshole', ids: [] });
  assert.match(none(b), /load error/);
  assert.doesNotMatch(none(b), /none: sshole/);
  b.ctx.ensureSearch(true); // the focus or a key: asked again
  await b.land('board/days/2026-12-01.search.json', { texts: { 'CVE-2026-93': 'Another' } });
  assert.match(none(b), /none: sshole/, 'read: the answer is certain');
  assert.doesNotMatch(none(b), /load error/);
});

test('a retry from the focus alone, in the same minute: the texts that come drop the kept empty answer', async () => {
  const b = live([light('CVE-2026-102', '2026-12-01')], { '2026-12-01': 1 }, 'sshole');
  b.ctx.Date = { now: () => Date.parse('2026-12-13T02:00:00Z'), parse: Date.parse };
  b.ctx.render();
  await b.fail('board/days/2026-12-01.search.json');
  await b.land('board/recent.json', { since: '2026-12-08T00:00:00Z', incidents: [] });
  assert.deepEqual(b.draws.at(-1), { q: 'sshole', ids: [] });
  const { length } = b.draws;
  b.ctx.ensureSearch(true); // the focus: nothing is drawn while it waits
  await b.land('board/days/2026-12-01.search.json', { texts: { 'CVE-2026-102': 'The SSHole flaw' } });
  assert.deepEqual(b.draws.at(-1), { q: 'sshole', ids: ['CVE-2026-102'] });
  assert.equal(b.draws.length, length + 1);
});

test('texts that come with no search on keep the drawn answer: 더 보기 still adds to it', async () => {
  const b = live([light('CVE-2026-103', '2026-12-13')], { '2026-12-13': 1 }, '');
  b.ctx.Date = { now: () => Date.parse('2026-12-13T02:00:00Z'), parse: Date.parse };
  b.ctx.render();
  const answer = b.ctx.filtered();
  b.ctx.ensureSearch(true);
  await b.land('board/days/2026-12-13.search.json', { texts: { 'CVE-2026-103': 'a' } });
  assert.equal(b.ctx.filtered(), answer);
});

test('a day whose texts came, then left the index: not missing, no whole week for it, the other days still asked', async () => {
  const b = live([light('CVE-2026-104', '2026-12-01')], { '2026-12-01': 1, '2026-12-13': 1 }, 'sshole');
  b.ctx.render();
  await b.land('board/days/2026-12-01.search.json', { texts: { 'CVE-2026-104': 'Another' } });
  b.ctx.dayCounts = { '2026-12-13': 1 }; // a refresh's index.json
  b.ctx.incidents = [...b.ctx.incidents, light('CVE-2026-105', '2026-12-13')];
  b.ctx.render();
  assert.deepEqual(b.asked, ['board/days/2026-12-01.search.json', 'board/days/2026-12-13.search.json']);
  await b.land('board/days/2026-12-13.search.json', { texts: { 'CVE-2026-105': 'Another' } });
  assert.deepEqual(b.draws.at(-1), { q: 'sshole', ids: [] });
  assert.match(none(b), /none: sshole/);
  assert.doesNotMatch(none(b), /load error/);
});

test('a failed search file whose rows the week brings whole: the answer is certain', async () => {
  const b = live([light('CVE-2026-94', '2026-12-13')], { '2026-12-13': 1 }, 'sshole');
  b.ctx.render();
  await b.fail('board/days/2026-12-13.search.json');
  await b.land('board/recent.json', { since: '2026-12-08T00:00:00Z', incidents: [full('CVE-2026-94', '2026-12-13', 'Another')] });
  assert.match(none(b), /none: sshole/);
});

test('a row view of a day not listed, held by no week: "none" is not certain either', async () => {
  const b = live([light('CVE-2026-95', '2026-12-01')], { '2026-12-13': 1 }, 'sshole');
  b.ctx.render();
  await b.land('board/recent.json', { since: '2026-12-08T00:00:00Z', incidents: [] });
  assert.match(none(b), /load error/);
});

test('a reload\'s place or a link waits for the texts asked again after a refresh dropped the first, and stops on a failure', async () => {
  const texts = 'board/days/2026-12-13.search.json';
  for (const fails of [false, true]) {
    const b = live([light('CVE-2026-96', '2026-12-13')], { '2026-12-13': 1 });
    let done = false;
    b.ctx.render();
    b.ctx.settled().then(() => { done = true; });
    b.ctx.checkForNew();
    await b.land('status.json', { updated: 'u2' });
    await b.fail('board/recent.json'); // the refresh itself fails
    await b.land(texts, { texts: {} }); // the dropped ones
    assert.equal(done, false, 'the search is not answered yet');
    if (!fails) await b.land(texts, { texts: { 'CVE-2026-96': 'The SSHole flaw' } });
    else {
      await b.fail(texts);
      assert.equal(done, false, 'the week is asked instead');
      await b.fail('board/recent.json');
    }
    assert.equal(done, true);
    assert.equal(b.asked.filter((n) => n === texts).length, 2, 'nothing asked again after that');
    if (!fails) assert.deepEqual(b.draws.at(-1), { q: 'sshole', ids: ['CVE-2026-96'] });
  }
});

test('a reload\'s place or a link with a search waits for the week\'s older days too', async () => {
  const b = live([light('CVE-2026-97', '2026-12-13')], { '2026-12-09': 1, '2026-12-13': 1 });
  let done = false;
  b.ctx.render();
  b.ctx.loadWeekDays('2026-12-12');
  b.ctx.settled().then(() => { done = true; });
  await b.land('board/days/2026-12-13.search.json', { texts: {} });
  assert.equal(done, false);
  await b.land('board/days/2026-12-09.json', { incidents: [light('CVE-2026-98', '2026-12-09')] });
  assert.equal(done, false, 'their texts are asked by their redraw');
  await b.land('board/days/2026-12-09.search.json', { texts: {} });
  assert.equal(done, true);
});

test('the open filter panel is counted again by the redraw that answers the search, once; a closed one never', async () => {
  for (const hidden of [false, true]) {
    const b = live([light('CVE-2026-99', '2026-12-13'), light('CVE-2026-100', '2026-12-13')], { '2026-12-13': 2 });
    b.ctx.panel.hidden = hidden;
    b.ctx.render();
    b.ctx.render(); // still waiting
    assert.deepEqual([...b.ctx.counts], []);
    await b.land('board/days/2026-12-13.search.json', { texts: { 'CVE-2026-99': 'The SSHole flaw' } });
    assert.deepEqual(b.ctx.counts.map((c) => [...c]), hidden ? [] : [[1, false]], 'on the answer, not as the panel opens');
    b.ctx.render(); // answered already
    assert.equal(b.ctx.counts.length, hidden ? 0 : 1);
  }
});

test('the open filter panel is not counted again where no search is on, or as one is cleared while it waits', async () => {
  const b = live([light('CVE-2026-101', '2026-12-13')], { '2026-12-09': 1, '2026-12-13': 1 }, '');
  b.ctx.panel.hidden = false;
  b.ctx.render();
  b.ctx.loadWeekDays('2026-12-12');
  await b.land('board/days/2026-12-09.json', { incidents: [] });
  b.ctx.filter = { query: 'sshole', picks: [] };
  b.ctx.render();
  b.ctx.filter = { query: '', picks: [] };
  b.ctx.render();
  await b.land('board/days/2026-12-13.search.json', { texts: {} });
  assert.deepEqual([...b.ctx.counts], []);
});

// 이전 사건 불러오기 by days (fetchOlder, pressDays).
function older(counts, files = {}, held = []) {
  const asked = [];
  const ctx = {
    incidents: held, dayCounts: counts, olderSince: '', Promise, onBoard,
    olderMonths: counts ? Object.keys(counts).filter((d) => counts[d] > 0).sort().reverse() : ['2026-11', '2026-10'],
    getJson: (name) => { asked.push(name); return Promise.resolve(files[name] || { incidents: [inc(`CVE-${name.replace(/\D/g, '')}`, '2026-11-01')] }); },
    refreshProducts: () => {},
  };
  runInNewContext(['var x = 0;', cut('async function fetchOlder\\(until\\) \\{'), cut('function pressDays\\(until, room\\) \\{'), cut('function mergeHeld\\(list\\) \\{')].join('\n'), ctx);
  return { ctx, asked };
}
const days = (n, count, from = 30) => Object.fromEntries(Array.from({ length: n }, (_, k) => [`2026-10-${String(from - k).padStart(2, '0')}`, count]));

test('a press reads days newest first until about 500 Incidents, at least one day', async () => {
  const { ctx, asked } = older({ '2026-11-03': 300, '2026-11-02': 250, '2026-11-01': 10, '2026-10-31': 0 });
  assert.equal(await ctx.fetchOlder(), 2);
  assert.deepEqual(asked, ['board/days/2026-11-03.json', 'board/days/2026-11-02.json']);
  assert.equal(ctx.olderSince, '2026-11-02', 'the line under the list says down to which day');
  const big = older({ '2026-11-03': 900, '2026-11-02': 5 });
  await big.ctx.fetchOlder();
  assert.deepEqual(big.asked, ['board/days/2026-11-03.json']);
  assert.deepEqual([...big.ctx.olderMonths], ['2026-11-02'], 'a day with no Incident is no request, and is not left to read');
});

test('a press reads at most 30 days (30 requests), also when a day adds nothing', async () => {
  const { ctx, asked } = older(days(25, 1, 30), { 'board/days/2026-10-30.json': { incidents: [] } });
  await ctx.fetchOlder();
  assert.equal(asked.length, 25);
  const many = older({ ...days(29, 1, 29), '2026-10-30': 1 });
  await many.ctx.fetchOlder();
  assert.equal(many.asked.length, 30);
  const empty = older({ ...days(29, 1, 29), '2026-10-30': 1 }, Object.fromEntries(Object.keys({ ...days(29, 1, 29), '2026-10-30': 1 }).map((d) => [`board/days/${d}.json`, { incidents: [] }])));
  await empty.ctx.fetchOlder();
  assert.equal(empty.asked.length, 30, 'days that add nothing go on, but never past 30 requests');
});

test('a date filter loads down to its day, 30 at a time; without `days`, the month files as before', async () => {
  const { ctx, asked } = older(days(29, 50, 29));
  await ctx.fetchOlder('2026-10-05');
  assert.equal(asked.length, 25);
  assert.equal(ctx.olderSince, '2026-10-05');
  const months = older(null);
  await months.ctx.fetchOlder();
  assert.deepEqual([months.asked, months.ctx.olderSince], [['board/2026-11.json'], '2026-11-01']);
});

test('the week\'s merge keeps the older days\' row views, as it keeps older months', () => {
  const old = inc('CVE-2026-61', '2026-12-01', { rows: true });
  const weekRow = inc('CVE-2026-62', '2026-12-10', { rows: true });
  const kept = mergeIncidents([old, weekRow], [], true, '2026-12-07T10:00:00Z').incidents;
  assert.deepEqual(kept.map((i) => i.id), ['CVE-2026-61']);
  assert.deepEqual(mergeIncidents([old, weekRow], [], true).incidents, [], 'no `since`: every row view goes, as before');
  assert.match(app, /if \(!page && \(older \|\| \(fullFailed && !asked\)\)\) return body\.replaceChildren\(errorBanner\(\)\);/,
    'an older row view whose page misses shows the error, never the week again and again');
});
