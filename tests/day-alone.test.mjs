// A day alone is drawn with no time. A source that wrote a day and no time is shown as that day. The Pipeline's
// document says so: `published_day` is the day as written ("2026-11-24") and `published` its midnight UTC, a number
// to order by and never a time to show. Without the value, everything is drawn as before.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
import { dayAge, filterBoard, foldByVendor, localDay, localTime, mergeIncidents, publishedAt, publishedDay, useVendors, WORDS } from '../web/board.mjs';
import { allFeedResponse, feedResponse, productFeedResponse } from '../edge/feed.mjs';
import { dayResponse } from '../edge/lists.mjs';
import { pageResponse } from '../edge/page.mjs';
import { productResponse } from '../edge/product.mjs';

useVendors({});
const zoneDay = (timeZone) => (iso) => new Intl.DateTimeFormat('en-CA', { timeZone, year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date(iso));
const la = zoneDay('America/Los_Angeles'); // west of UTC: the midnight UTC of 11-24 is 11-23 there
const seoul = zoneDay('Asia/Seoul');

const DAY = '2026-11-24';
const MIDNIGHT = `${DAY}T00:00:00Z`;
const amd = (n, published, extra = {}) => ({ id: `CVE-2026-7${n}`, cves: [`CVE-2026-7${n}`], first_seen: '2026-11-25T03:00:00Z', published, cvss: 5,
  products: [{ id: `amd:part_${n}`, name: `Part ${n}` }], mentions: [], brief: { text: '' }, ...extra });
const alone = (n, extra = {}) => amd(n, MIDNIGHT, { published_day: DAY, ...extra });

test('a day alone is its written day; a value that is no day is none', () => {
  assert.equal(publishedDay(alone(1)), DAY);
  for (const bad of [undefined, null, '', MIDNIGHT, '24.11.2026', 20261124, '2026-11-24 ']) assert.equal(publishedDay({ published_day: bad }), '', String(bad));
});

test('a vendor fold gathers a day alone on its written day, in a zone west of UTC too', () => {
  // 10:00 UTC: 02:00 on 11-24 in Los Angeles, 19:00 on 11-24 in Seoul
  const rows = [alone(1), alone(2), amd(3, '2026-11-24T10:00:00Z')];
  for (const dayOf of [la, seoul]) {
    const [fold, ...rest] = foldByVendor(rows, 3, dayOf);
    assert.deepEqual([fold.fold, fold.incidents.length, rest.length], [`amd ${DAY}`, 3, 0]);
  }
});

test('the date filter keeps a day alone on its written day and nowhere else, in a zone west of UTC too', () => {
  const now = Date.parse('2026-11-26T00:00:00Z');
  const ids = (filter) => filterBoard([alone(1)], [], '', now, filter).list.map((i) => i.id);
  // In Los Angeles the midnight UTC of 11-24 is the evening of 11-23: the visitor's day of the moment is not the written
  // day, so a filter that took the visitor's day (as the row's date does for a timed row) would lose it.
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  process.env.TZ = 'America/Los_Angeles';
  try {
    assert.equal(localDay(MIDNIGHT), '2026-11-23'); // the zone took
    assert.deepEqual(ids({ from: DAY, to: DAY }), ['CVE-2026-71']);
    assert.deepEqual(ids({ to: '2026-11-23' }), []);
    assert.deepEqual(ids({ from: '2026-11-25' }), []);
  } finally {
    process.env.TZ = zone; // Node takes a new TZ at once; deleting the key would leave Los Angeles
  }
});

test('a day alone is so many whole calendar days old from the visitor\'s today: never hours, never ahead, a day from 30 on', () => {
  const at = (h) => new Date(2026, 10, 27, h); // the visitor's own 11-27, before and after 09:00
  for (const today of [at(0), at(1), at(8), at(10), at(23)]) {
    assert.equal(dayAge(DAY, today), 3);
    assert.equal(dayAge('2026-11-27', today), 0);
    assert.equal(dayAge('2026-11-28', today), 0); // ahead of a visitor west of the source's zone: today, never tomorrow
  }
  assert.equal(dayAge('2026-10-29', at(12)), 29);
  assert.equal(dayAge('2026-10-28', at(12)), null);
});

test('a row view that only gains or loses its day alone replaces the held Incident', () => {
  const full = { ...amd(1, MIDNIGHT), summary: { at: '2026-11-25T04:00:00Z' } };
  const row = { ...full, rows: true };
  assert.equal(mergeIncidents([full], [row]).incidents[0], full); // nothing the row shows changed
  const gained = { ...row, published_day: DAY };
  assert.equal(mergeIncidents([full], [gained]).incidents[0], gained);
  assert.equal(mergeIncidents([{ ...full, published_day: DAY }], [row]).incidents[0], row);
});

// The Board's row (web/app.mjs dateCell) needs a DOM: it runs here with a stand-in for el(), as headers.test.mjs runs pinCount.
const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
const dayOnly = [...app.matchAll(/ dayOnly: '([^']+)'/g)].map((m) => m[1]);
const el = (tag, cls = '', text = '') => ({ tag, cls, text, title: '', dateTime: '', kids: [], append(...k) { this.kids.push(...k); } });
const dateCell = (lang, today) => runInNewContext(`(${app.match(/function dateCell[\s\S]*?\n\}/)[0]})`, {
  el, lang, publishedAt, publishedDay, localDay, localTime, ago: () => 'AGO', dayAge: (day) => dayAge(day, today),
  dayFormat: (code) => new Intl.RelativeTimeFormat(code, { numeric: 'auto' }),
  TEXT: { ko: { published: '처음 게시', firstSeen: 'FIRST', firstSeenAt: (c) => `처음 확인 ${c}`, dayOnly: dayOnly[0], noTime: WORDS.ko.noTime },
    en: { published: 'First published', firstSeen: 'FIRST', firstSeenAt: (c) => `first seen ${c}`, dayOnly: dayOnly[1], noTime: WORDS.en.noTime } } });
const shown = (cell) => cell.kids.map((k) => (typeof k === 'string' ? k : k.text));

// Where the clock stands, the mark "시각 없음"; the tooltip's reason is its sentence.
test('the Board\'s row draws a day alone as the written day and "no time" where the clock stands; its tooltip counts whole days and says why', () => {
  assert.equal(dayOnly.length, 3); // ko, en, ja
  assert.deepEqual(dayOnly, ['원문에 날짜만 있어 시각은 없습니다.', 'The source lists only the date, with no time.', '原文に日付しかなく、時刻はありません。']);
  assert.deepEqual(['ko', 'en', 'ja'].map((l) => WORDS[l].noTime), ['시각 없음', 'no time', '時刻なし']);
  const today = new Date(2026, 10, 27, 8);
  const cell = dateCell('ko', today)(alone(1));
  assert.deepEqual([cell.dateTime, shown(cell)], [DAY, [DAY, ' ', '시각 없음']]);
  assert.deepEqual(shown(dateCell('en', today)(alone(1))), [DAY, ' ', 'no time']);
  assert.equal(cell.title, `처음 게시 · 3일 전 · ${dayOnly[0]}`);
  assert.equal(dateCell('ko', new Date(2026, 10, 24, 1))(alone(1)).title, `처음 게시 · 오늘 · ${dayOnly[0]}`);
  assert.equal(dateCell('en', new Date(2026, 10, 25, 23))(alone(1)).title, `First published · yesterday · ${dayOnly[1]}`);
  assert.equal(dateCell('ko', new Date(2027, 0, 20))(alone(1)).title, `처음 게시 · ${DAY} · ${dayOnly[0]}`); // from 30 days on, the day
  // Without the value: as today, the visitor's day over the clock and its zone's name, "ago" by the moment.
  const timed = dateCell('ko', today)(amd(2, '2026-11-24T10:00:00Z'));
  const d = new Date('2026-11-24T10:00:00Z');
  assert.deepEqual([timed.dateTime, shown(timed), timed.title],
    ['2026-11-24T10:00:00Z', [localDay(d), ' ', `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')} ${localTime(d).split(' ')[2]}`], '처음 게시 · AGO']);
});

// The Functions, behind a fake R2 binding.
const store = (docs) => ({ get: async (key) => { const all = { 'vendors.json': {}, ...docs }; return Object.hasOwn(all, key) ? { text: async () => JSON.stringify(all[key]) } : null; } });
const INCIDENT = { id: 'CVE-2026-7001', cves: ['CVE-2026-7001'], first_seen: '2026-11-25T03:00:00Z', published: MIDNIGHT, published_day: DAY, cvss: 9.8,
  brief: { text: 'b' }, mentions: [], products: [{ id: 'grafana:grafana', name: 'Grafana' }],
  summary: { incident: true, products: ['Grafana'], ko: { title: '그라파나 문제', summary: 'S' }, en: { title: 'Grafana flaw', summary: 'S' } } };
const pageOf = async (doc, lang) => (await pageResponse(store({ 'pages/CVE-2026-7001.json': doc }), lang, 'CVE-2026-7001', Date.parse('2026-11-26T00:00:00Z'))).text();
const head = (html) => html.split('<p class="lead">')[0].split('<div class="details">')[0];

test('the Incident page draws a day alone as the day with no clock the script could rewrite; JSON-LD says the day', async () => {
  for (const lang of ['ko', 'en', 'ja']) {
    const html = await pageOf(INCIDENT, lang);
    // no datetime: LOCAL_TIME leaves it; the mark beside it, outside the <time>, on one line as a time is
    assert.match(head(html), new RegExp(`<span class="c-date"><span><time>${DAY}</time> ${WORDS[lang].noTime}</span></span>`), lang);
    assert.doesNotMatch(html, /T00:00:00/, lang); // the midnight is nowhere on the page
    assert.doesNotMatch(html, /<dt>(처음 확인|First seen|初回確認)<\/dt>/, lang); // the head shows the publish time
    const ld = JSON.parse(/<script type="application\/ld\+json">([^<]*)<\/script>/.exec(html)[1]);
    assert.deepEqual([ld.datePublished, ld.dateCreated], [DAY, '2026-11-25T03:00:00Z'], lang);
  }
  // the timeline's published step, a day alone, says so too; the catalog's day is a day by nature and does not
  const steps = await pageOf({ ...INCIDENT, timeline: [{ point: 'published', date: DAY }, { point: 'kev_listed', date: '2026-11-25' }] }, 'ko');
  assert.match(steps, new RegExp(`<dt>처음 게시</dt><dd><span><time class="nw">${DAY}</time> 시각 없음</span></dd><dt>CISA KEV 등재</dt><dd><span class="nw">2026-11-25</span></dd>`));
  const timed = await pageOf({ ...INCIDENT, published: '2026-11-24T10:00:00Z', published_day: undefined }, 'ko');
  assert.match(head(timed), /<span class="c-date"><time datetime="2026-11-24T10:00:00.000Z">2026-11-24 19:00 KST<\/time><\/span>/);
  assert.equal(JSON.parse(/<script type="application\/ld\+json">([^<]*)<\/script>/.exec(timed)[1]).datePublished, '2026-11-24T10:00:00Z');
});

const SLUG = '3e96ab9cc2cec1ca';
const entry = (n, extra = {}) => ({ id: `CVE-2026-${n}`, url: `https://patchticker.com/i/CVE-2026-${n}`, first_seen: '2026-11-25T03:00:00Z',
  published: '2026-11-23T10:00:00Z', level: 'high', exploited: false, cvss: 7.5, cve_count: 1, cves: [`CVE-2026-${n}`], fixed: '', title_en: `Flaw ${n}`, title_ko: `취약점 ${n}`, ...extra });
const lone = entry(1, { published: MIDNIGHT, published_day: DAY });
const timedEntry = entry(2);

test('a product page draws a day alone as the day, in its list and as its newest', async () => {
  const docs = { [`check/p/${SLUG}.json`]: { product: 'OpenSSH', id: 'openbsd:openssh', incidents: [lone, timedEntry] } };
  const html = await (await productResponse(store(docs), 'ko', SLUG, Date.parse('2026-11-26T00:00:00Z'))).text();
  assert.match(html, new RegExp(`<span class="loud risk-high"><b class="word">위험</b></span> <span><time>${DAY}</time> 시각 없음</span></p><a class="pl-title" href="/i/CVE-2026-1">`));
  assert.match(html, new RegExp(`<dt>가장 최근</dt><dd><span><time>${DAY}</time> 시각 없음</span></dd>`)); // the newest is the day alone (its midnight is the later moment)
  assert.match(html, /<time datetime="2026-11-23T10:00:00.000Z">2026-11-23 19:00 KST<\/time><\/p><a class="pl-title" href="\/i\/CVE-2026-2">/); // as before
  assert.doesNotMatch(html, /T00:00:00/);
});

test('a day list keeps drawing when the Incident was first seen, a day alone too', async () => {
  const docs = { 'lists/index.json': { days: { '2026-11-25': 2 }, products: [] }, 'lists/d/2026-11-25.json': { day: '2026-11-25', incidents: [lone, timedEntry] } };
  const html = await (await dayResponse(store(docs), 'ko', '2026-11-25')).text();
  assert.equal([...html.matchAll(/<time datetime="2026-11-25T03:00:00.000Z">2026-11-25 12:00 KST<\/time>/g)].length, 2);
  assert.doesNotMatch(html, new RegExp(`<time>${DAY}</time>|T00:00:00`));
});

// RSS 2.0: "<pubDate> is an optional sub-element of <item>"; dc:date takes a W3C-DTF date, a day alone allowed. An
// item of a day alone has no pubDate and its day in dc:date.
const items = (xml) => [...xml.matchAll(/<item>.*?<\/item>/gs)].map((m) => m[0]);
const DC = /<rss version="2\.0" xmlns:atom="http:\/\/www\.w3\.org\/2005\/Atom" xmlns:dc="http:\/\/purl\.org\/dc\/elements\/1\.1\/">/;
function assertDated(xml, label) {
  assert.match(xml, DC, label);
  const [first, second] = items(xml);
  assert.match(first, new RegExp(`<dc:date>${DAY}</dc:date>`), label);
  assert.doesNotMatch(first, /<pubDate>/, label);
  assert.match(second, /<pubDate>Mon, 23 Nov 2026 10:00:00 GMT<\/pubDate>/, label);
  assert.doesNotMatch(second, /<dc:date>/, label);
  // the channel's time: when the newest item was first seen, never its made-up midnight
  assert.match(xml, /<lastBuildDate>Wed, 25 Nov 2026 03:00:00 GMT<\/lastBuildDate>/, label);
  assert.doesNotMatch(xml, /00:00:00 GMT/, label);
}

test('the feeds give an item of a day alone no time: no pubDate, its day in dc:date', async () => {
  const main = { incidents: [{ ...INCIDENT, id: 'CVE-2026-1', cves: ['CVE-2026-1'] }, { ...INCIDENT, id: 'CVE-2026-2', cves: ['CVE-2026-2'], published: '2026-11-23T10:00:00Z', published_day: undefined }] };
  assertDated(await (await feedResponse(store({ 'board/feed.json': main }), 'ko')).text(), 'feed.xml');
  const tags = { tags: { ko: [], en: [] } };
  assertDated(await (await allFeedResponse(store({ 'board/feed-all.json': { incidents: [{ ...lone, ...tags }, { ...timedEntry, ...tags }] } }), 'en')).text(), 'feed/all.xml');
  const docs = { 'check/index.json': { openssh: [SLUG] }, [`check/p/${SLUG}.json`]: { product: 'OpenSSH', id: 'openbsd:openssh', incidents: [lone, timedEntry] } };
  const asked = await productFeedResponse(store(docs), new Request('https://patchticker.com/feed.xml?products=openssh'), 'ko', Date.parse('2026-11-26T00:00:00Z'));
  assertDated(await asked.text(), 'feed.xml?products=');
});
