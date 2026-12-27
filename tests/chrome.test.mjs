// The Board's chrome (web/app.mjs pieces in node:vm, as headers.test.mjs runs them): the search bar's end lane, the
// older months, the jump buttons.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8').replace(/\r\n/g, '\n');

// The end lane's observer sets --lane on #bar, which tokenOverflow's observer watches one level up. Set inside the
// callback, the browser reports "ResizeObserver loop completed with undelivered notifications" at load and on
// resizes.
test('the end lane is set in the next frame, never inside its ResizeObserver callback', () => {
  const code = app.match(/function setLane\(\)[\s\S]*?\.observe\(\$\('bar'\)\.querySelector\('\.bar-end'\)\);/)[0];
  const set = [];
  const frames = [];
  let seen;
  const end = { offsetWidth: 80.4 };
  const bar = { style: { setProperty: (key, value) => set.push([key, value]) }, querySelector: () => end };
  vm.runInNewContext(code, { $: () => bar, requestAnimationFrame: (f) => frames.push(f),
    ResizeObserver: class { constructor(f) { seen = f; } observe() {} } });
  seen([{ target: end }]);
  assert.deepEqual(set, []); // nothing set while the browser delivers its notifications
  frames.splice(0).forEach((f) => f());
  assert.deepEqual(set, [['--lane', '81px']]);
});

// The end lane (count, clear-all) follows the field as typed, not the query the Board holds until its redraw a beat
// later; picks and the panel's conditions keep it.
test('an emptied field narrows nothing while only its old query is in force', () => {
  const code = `${app.match(/const osPicks[\s\S]*?\nconst activeFilters[^\n]*\n/)[0]}${app.match(/const barNarrowed[^\n]*\n/)[0]}barNarrowed();`;
  const run = (value, change) => vm.runInNewContext(code, { $: () => ({ value }),
    filter: { picks: [], query: '', risk: [], kev: false, from: '', to: '', cvssMin: 0, cve: '', has: [], ...change } });
  assert.equal(run('', { query: 'nginx' }), false);
  assert.equal(run('n', {}), true);
  assert.equal(run('', { query: 'nginx', kev: true }), true);
  assert.equal(run('', { query: 'nginx', picks: ['p:1'] }), true);
});

// fetchOlder from app.mjs in node:vm over a fake getJson that serves hand-made months.
function olderMonths(week, files) {
  const asked = [];
  const ctx = vm.createContext({ onBoard: () => true, refreshProducts() {},
    getJson: async (path) => { asked.push(path); if (!files[path.slice(6, 13)]) throw new Error(path); return { incidents: files[path.slice(6, 13)] }; } }); // null: a file that fails
  vm.runInContext(`let incidents = ${JSON.stringify(week)}, olderMonths = [], olderSince = '', dayCounts = null;
    const index = { months: ${JSON.stringify(Object.keys(files).sort())} };
    ${app.match(/\n {4}olderMonths = [^\n]*/)[0]}
    ${app.match(/function mergeHeld\([\s\S]*?\n\}/)[0]}
    ${app.match(/async function fetchOlder\([\s\S]*?\n\}/)[0]}`, ctx);
  const plain = (value) => (typeof value?.then === 'function' ? value : JSON.parse(JSON.stringify(value))); // vm's arrays
  return { asked, run: (code) => plain(vm.runInContext(code, ctx)) };
}
const inc = (id, month) => ({ id, first_seen: `${month}-15T00:00:00Z` });

test('older Incidents come one month a press, newest first, and nothing older is asked before', async () => {
  const { asked, run } = olderMonths([inc('w1', '2026-12')], {
    '2026-09': [inc('s1', '2026-09')], '2026-10': [inc('o1', '2026-10'), inc('o2', '2026-10')], '2026-11': [inc('n1', '2026-11')] });
  assert.deepEqual(run('olderMonths'), ['2026-11', '2026-10', '2026-09']);
  assert.deepEqual(asked, []);
  assert.equal(await run('fetchOlder()'), 1);
  assert.deepEqual(asked, ['board/2026-11.json']);
  assert.deepEqual([run('olderMonths'), run('olderSince'), run('incidents.length')], [['2026-10', '2026-09'], '2026-11-01', 2]);
  assert.equal(await run('fetchOlder()'), 2);
  assert.deepEqual(asked.slice(1), ['board/2026-10.json']);
});

test('a month that adds nothing older does not end the press while older months remain', async () => {
  // the month the week starts in can hold only what the week has already (the kept folder's 2026-11)
  const { asked, run } = olderMonths([inc('n1', '2026-11')], { '2026-10': [inc('o1', '2026-10')], '2026-11': [inc('n1', '2026-11')] });
  assert.equal(await run('fetchOlder()'), 1);
  assert.deepEqual(asked, ['board/2026-11.json', 'board/2026-10.json']);
  assert.deepEqual(run('olderMonths'), []);
});

test('how far back the Board reaches is said in every language, with the day and the count', () => {
  const lines = [...app.matchAll(/^ {4}(olderSince: .*),$/gm)].map((m) => vm.runInNewContext(`({${m[1]}})`, { num: String })); // num: board.mjs count writer
  assert.equal(lines.length, 3); // ko, en, ja
  for (const t of lines) {
    assert.match(t.olderSince('2026-10-01', 6), /2026-10-01\D+6/);
    for (const key of ['answerSince', 'scopeSince', 'clearSince']) assert.match(t[key]('2026-10-01'), /2026-10-01/);
  }
});

// The feeds menu's last line is the command of Slack's RSS app for the main feed, in the page's language, and 복사
// copies what each entry shows (the address, or that command).
test('the feeds menu shows the Slack command for the main feed in the page language, and 복사 copies what is shown', async () => {
  const els = {};
  const $ = (id) => (els[id] ??= { id, textContent: '', hidden: false, url: '',
    set href(path) { this.url = new URL(path, 'https://patchticker.com/').href; }, get href() { return this.url; } });
  const copied = [];
  const ctx = vm.createContext({ $, URL, lang: 'en', TEXT: { en: { copy: 'Copy' } }, filter: { picks: [] }, products: [],
    feedPath: (l) => (l === 'en' ? '/en/feed.xml' : '/feed.xml'), productFeed: () => null, stampCopied() {}, clearTimeout,
    setTimeout: () => 0, navigator: { clipboard: { writeText: async (text) => { copied.push(text); } } } });
  vm.runInContext(`${app.match(/function feedRows\(\)[\s\S]*?\n\}/)[0]} feedRows();`, ctx);
  assert.equal($('feed-slack-url').textContent, '/feed subscribe https://patchticker.com/en/feed.xml');
  const onCopy = vm.runInContext(`(${app.match(/menu\.addEventListener\('click', (async \(event\) => \{[\s\S]*?\n {2}\})\);/)[1]})`, ctx);
  for (const copy of ['feed-slack', 'feed-main']) await onCopy({ target: { closest: () => ({ dataset: { copy } }) } });
  assert.deepEqual(copied, ['/feed subscribe https://patchticker.com/en/feed.xml', 'https://patchticker.com/en/feed.xml']);
});

// On a phone the jump column shows while the page moves and rests 2 s after. A redraw (the first rows, typing, a
// refresh, 더 보기) is no move: woken by render, it stood over the first screen's rows.
test('only a scroll wakes the phone jump column; a redraw keeps it at rest, and the page starts at rest', () => {
  const classes = (list = []) => { const s = new Set(list); return { s, toggle: (c, on) => (on ? s.add(c) : s.delete(c)), add: (c) => s.add(c), remove: (c) => s.delete(c), contains: (c) => s.has(c) }; };
  const els = {};
  const $ = (id) => (els[id] ??= { classList: classes(), style: { setProperty() {} }, hidden: false, setAttribute() {}, getBoundingClientRect: () => ({ bottom: 0 }) });
  const body = { classList: classes(['jump-idle']) };
  const timers = [];
  let onScroll;
  const frames = [];
  const ctx = vm.createContext({ $, innerHeight: 844, scrollY: 0, document: { body, documentElement: { scrollHeight: 9000 } },
    stickyPart: () => ({ getBoundingClientRect: () => ({ bottom: 64 }) }), rest() {}, stuckOn: false, stepPressed: 0, STEP_HOLD: 5000,
    jumpIdle: 0, jumpQueued: false, Date, clearTimeout() {}, setTimeout: (f, ms) => timers.push([f, ms]),
    requestAnimationFrame: (f) => frames.push(f), addEventListener: (type, f) => { if (type === 'scroll') onScroll = f; } });
  vm.runInContext(`${app.match(/function placeJump\([\s\S]*?\n\}/)[0]}
    ${app.match(/addEventListener\('scroll', \(\) => \{\n {2}if \(!jumpQueued\)[\s\S]*?\{ passive: true \}\);/)[0]}`, ctx);
  vm.runInContext('placeJump()', ctx); // as render() and addPage() call it
  assert.equal(body.classList.contains('jump-idle'), true);
  assert.equal(timers.length, 0);
  onScroll();
  frames.splice(0).forEach((f) => f(16.7)); // a frame callback gets a time stamp
  assert.equal(body.classList.contains('jump-idle'), false);
  assert.deepEqual(timers.map(([, ms]) => ms), [2000]);
  timers[0][0]();
  assert.equal(body.classList.contains('jump-idle'), true);
  const html = readFileSync(new URL('../web/index.html', import.meta.url), 'utf8');
  assert.match(html.match(/<body[^>]*>/)[0], /class="[^"]*\bjump-idle\b/); // nothing floats over the loading Board
});

test('a reload, a date filter or a link loads down to the month it needs, and no further', async () => {
  const files = { '2026-09': [inc('s1', '2026-09')], '2026-10': [inc('o1', '2026-10')], '2026-11': [inc('n1', '2026-11')] };
  const down = olderMonths([], files);
  assert.equal(await down.run("fetchOlder('2026-10')"), 2);
  assert.deepEqual([down.asked, down.run('olderSince')], [['board/2026-11.json', 'board/2026-10.json'], '2026-10-01']);
  // its month already loaded (필터 적용 again under the same start date): nothing more is asked
  assert.equal(await down.run("fetchOlder('2026-10')"), 0);
  assert.equal(await down.run("fetchOlder('2026-11')"), 0);
  assert.deepEqual(down.asked, ['board/2026-11.json', 'board/2026-10.json']);
  const all = olderMonths([], files);
  assert.equal(await all.run("fetchOlder('')"), 3);
  // a month that fails keeps what came before it on the Board, and is asked again next time
  const failing = olderMonths([], { ...files, '2026-10': null });
  await assert.rejects(failing.run("fetchOlder('')"));
  assert.deepEqual([failing.run('incidents.map((i) => i.id)'), failing.run('olderMonths')], [['n1'], ['2026-10', '2026-09']]);
});
