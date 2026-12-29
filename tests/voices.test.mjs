// The Two Voices Rule: the Board's Easy view keeps its fields and its fixed lines. The one-sentence field (`easy`) is
// also the one-line summary (board.mjs oneLine): drawn calm in exactly four places, the Board's Normal opened row
// (once, first in its body), the page's lead line, its descriptions and the feed item's first paragraph. Every other
// Easy field reaches nothing edge/ renders. The kept pages cannot prove it (none of them reaches every branch), so
// made-up documents carry a marker in every Easy field.
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
import { allFeedResponse, feedResponse, productFeedResponse } from '../edge/feed.mjs';
import { homeResponse } from '../edge/home.mjs';
import { dayResponse, daysResponse, productsResponse } from '../edge/lists.mjs';
import { LOCAL_TIME, pageResponse, TEXT as PAGE_TEXT } from '../edge/page.mjs';
import { productResponse } from '../edge/product.mjs';
import { escapeXml } from '../edge/shared.mjs';
import * as BOARD from '../web/board.mjs';
import { TODO, WORDS } from '../web/board.mjs';
import { CWE_NAMES } from '../web/cwe-names.mjs';

const MARK = 'EASY-MARKER';
const ONE = 'ONE-LINE-MARKER'; // the one-sentence field, said with a "!" ("！" in Japanese) to prove it is calmed
const calm = (l) => `${ONE} ${l} sentence${l === 'ja' ? '。' : '.'}`;
const LANGS = ['ko', 'en', 'ja'];
const NOW = Date.parse('2026-11-09T12:00:00Z');
const easy = (l) => ({ easy: `${ONE} ${l} sentence${l === 'ja' ? '！' : '!'}`, easy_title: `${MARK} ${l} title`, easy_action: `${MARK} ${l} action`, easy_conditions: [`${MARK} ${l} condition`] });
const words = (l, extra = {}) => ({ title: `Title ${l}`, summary: `The summary in ${l}.`, conditions: [`A condition in ${l}`], mitigation: `Update, in ${l}.`, ...easy(l), ...extra });
const BASE = {
  id: 'CVE-2026-123158', cves: ['CVE-2026-123158'], first_seen: '2026-11-06T00:46:00Z', published: '2026-11-05T10:00:00Z', cvss: 9.8,
  kev: true, kev_date: '2026-11-07', brief: { text: 'sshole', lead: 'https://www.openssh.com/txt/release-9.9p2' },
  mentions: [{ kind: 'advisory', url: 'https://www.openssh.com/txt/release-9.9p2', title: 'OpenSSH 9.9p2 release notes' }],
  products: [{ id: 'openbsd:openssh', name: 'OpenSSH' }],
  quick_title: Object.fromEntries(LANGS.map((l) => [l, { title: `Quick ${l}`, easy_title: `${MARK} quick ${l}` }])),
  summary: { incident: true, products: ['OpenSSH'], platforms: ['Linux'], ...Object.fromEntries(LANGS.map((l) => [l, words(l)])) },
};
const made = (facts, extra = {}, doc = {}) => ({ ...BASE, ...doc,
  summary: { ...BASE.summary, ...facts, ...Object.fromEntries(LANGS.map((l) => [l, words(l, extra)])) } });
// One document per branch of what to do (board.mjs todoBlocks) and the group's.
const DOCS = {
  'no mitigation, no block': made({}, { mitigation: '' }),
  'a command': made({ command: 'sudo apk upgrade openssh' }),
  'a config line': made({ command: 'PasswordAuthentication no' }),
  'devices with a fixed version': made({ devices: ['Archer AX21', 'Archer AX55'], fixed: '1.2.3' }),
  'devices with none': made({ devices: ['Archer AX21'] }, { mitigation: '' }),
  'a table of four or more fixed lines': made({ fixes: Array.from({ length: 7 }, (_, k) => ({ for: `Server 20${10 + k}`, version: `10.0.${k}` })) }),
  'a stop-gap': made({ fixed: '9.9p2', stopgap: 'PasswordAuthentication no', stopgap_file: '/etc/ssh/sshd_config' }, { stopgap_then: 'Then restart sshd.' }),
  'a group of CVEs': made({ fixed: '9.9p2' }, {}, { cves: ['CVE-2026-123158', 'CVE-2026-123159', 'CVE-2026-123160'] }),
};
// A list document's entry with Easy keys beside its own, as a document might one day hold them.
const entry = (n) => ({ id: `CVE-2026-${n}`, url: `https://patchticker.com/i/CVE-2026-${n}`, first_seen: '2026-11-06T00:46:00Z', published: '2026-11-05T10:00:00Z',
  level: 'highest', exploited: true, cvss: 9.8, cve_count: 1, cves: [`CVE-2026-${n}`], fixed: '9.9p2', title_en: `Flaw ${n}`, title_ko: `취약점 ${n}`,
  tags: { ko: ['OpenSSH'], en: ['OpenSSH'] }, easy_title_ko: `${MARK} entry`, easy: `${MARK} entry`, ...easy('ko') });
const SLUG = '3e96ab9cc2cec1ca';
const store = (docs) => ({ get: async (key) => { const all = { 'vendors.json': {}, ...docs }; return Object.hasOwn(all, key) ? { text: async () => JSON.stringify(all[key]) } : null; } });
const LISTS = { 'lists/index.json': { days: { '2026-11-06': 1 }, products: [{ slug: SLUG, name: 'OpenSSH', count: 3 }] },
  'lists/d/2026-11-06.json': { day: '2026-11-06', incidents: [entry(123158)] },
  'check/index.json': { openssh: [SLUG] }, [`check/p/${SLUG}.json`]: { product: 'OpenSSH', id: 'openbsd:openssh', incidents: [entry(123158), entry(2), entry(3)] },
  'board/feed-all.json': { incidents: [entry(123158)] } };
const SHELL = '<html><head><title>t</title></head><body><main><!--home-links--></main></body></html>';
const home = (lang) => homeResponse({ request: new Request(`https://patchticker.com/${lang === 'en' ? 'en/' : ''}`), waitUntil: () => {},
  env: { DATA: store(LISTS), ASSETS: { fetch: async () => new Response(SHELL, { status: 200, headers: { 'content-type': 'text/html' } }) } } }, lang);

const count = (text, part) => text.split(part).length - 1;
test('the one-line summary is drawn calm in its three places only; no other Easy field reaches anything edge/ renders', async () => {
  for (const [name, doc] of Object.entries(DOCS)) {
    for (const lang of LANGS) {
      const page = await (await pageResponse(store({ 'pages/CVE-2026-123158.json': doc }), lang, 'CVE-2026-123158', NOW)).text();
      assert.match(page, /<h2 class="sec-head">(대처법|Mitigation|対処法)<\/h2>/, `${name} ${lang}: a page was drawn`);
      assert.ok(!page.includes(MARK), `${name}, the Incident page (${lang})`);
      // the lead line under the title, and the description (meta, og, JSON-LD): four times, nowhere else
      assert.ok(page.includes(`<p class="lead">${calm(lang)}</p>`), `${name}, the lead line (${lang})`);
      const description = /<meta name="description" content="([^"]*)">/.exec(page)[1];
      assert.equal(description, `${calm(lang)} The summary in ${lang}.`, `${name}, the description (${lang})`);
      assert.ok(page.includes(`<meta property="og:description" content="${description}">`), `${name}, og (${lang})`);
      assert.equal(JSON.parse(/<script type="application\/ld\+json">([^<]*)<\/script>/.exec(page)[1]).description, description, `${name} ${lang}`);
      assert.equal(count(page, ONE), 4, `${name}, the Incident page (${lang}): the one-line summary elsewhere`);
      const feed = await (await feedResponse(store({ 'board/feed.json': { incidents: [doc] } }), lang)).text();
      assert.match(feed, /<item>/, `${name} ${lang}: a feed item was drawn`);
      assert.ok(!feed.includes(MARK), `${name}, the feed (${lang})`);
      // the item's first paragraph, then the summary's
      assert.ok(feed.includes(`&lt;p&gt;${calm(lang)}&lt;/p&gt;&lt;p&gt;The summary in ${lang}.&lt;/p&gt;`), `${name}, the feed item (${lang}): ${feed}`);
      assert.equal(count(feed, ONE), 1, `${name}, the feed (${lang}): the one-line summary elsewhere`);
    }
  }
  const others = [];
  for (const lang of LANGS) {
    others.push([`product page ${lang}`, await productResponse(store(LISTS), lang, SLUG)], [`day page ${lang}`, await dayResponse(store(LISTS), lang, '2026-11-06')],
      [`days ${lang}`, await daysResponse(store(LISTS), lang)], [`products ${lang}`, await productsResponse(store(LISTS), lang)],
      [`whole-Board feed ${lang}`, await allFeedResponse(store(LISTS), lang)],
      [`products feed ${lang}`, await productFeedResponse(store(LISTS), new Request('https://patchticker.com/feed.xml?products=openssh'), lang, NOW)]);
  }
  for (const lang of ['ko', 'en']) others.push([`home ${lang}`, await home(lang)]);
  for (const [name, res] of others) {
    const body = await res.text();
    assert.equal(res.status, 200, name);
    // the day and product lists name days and products, the rest draw the entry
    if (!/^(days|products) /.test(name)) assert.match(body, /취약점 123158|Flaw 123158/, `${name}: the entry was drawn`);
    assert.ok(!body.includes(MARK), name);
    assert.ok(!body.includes(ONE), `${name}: the one-line summary`);
  }
});

// The none line is the Board's (WORDS.none), which its Normal panel said before; the page's own went.
test('with no mitigation and no block, the page says the none line, never the Summary\'s easy_action', async () => {
  const none = { ko: '아직 확인된 수정 버전이 없습니다. 아래 원문 링크를 확인하세요.', en: 'No fixed version has been confirmed yet. Check the source links below.',
    ja: '修正バージョンはまだ確認されていません。下の原文リンクを確認してください。' };
  for (const lang of LANGS) {
    const page = await (await pageResponse(store({ 'pages/CVE-2026-123158.json': DOCS['no mitigation, no block'] }), lang, 'CVE-2026-123158', NOW)).text();
    assert.ok(page.includes(`<h2 class="sec-head">${PAGE_TEXT[lang].mitigationHead}</h2><p>${none[lang]}</p>`), lang);
  }
});

// The Board's Normal view whole: a row as the Board draws it, closed (its title, its tags, its reason line: the risk
// word's why, a Highlight's evidence and pin reason) and opened (the panel's head: the searched CVE's line, the
// facts, the ring and the 제품 line; then every part: 대처법, the summary, conditions, fixed versions, distribution
// packages, the CVE lines, the CVE fold, the links), alone and as a member of an opened vendor fold under the fold's
// own row; and the copied list. app.mjs's own declarations run here in node:vm, taken out of its source by name as
// they stand (nothing is moved out of app.mjs), with its own TEXT, over a small stand-in DOM; what a reader gets is a
// node's text and its title and aria-label. The EPSS file and the CWE names table come in through the context, as a
// first opening has them once fetched (EPSS below). Not reached: the Board's list around the rows (render), and what
// a click or a key does.
const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8').replace(/\r\n/g, '\n'); // a CRLF checkout too
// A top-level declaration by name: a function, or a const that opens a block, to its closing line; else its one line.
function decl(name) {
  const at = new RegExp(`\\n((?:async )?function ${name}\\(|const ${name} = )`).exec(app);
  assert.ok(at, `app.mjs declares ${name}`);
  const rest = app.slice(at.index + 1);
  const first = rest.slice(0, rest.indexOf('\n'));
  if (!first.startsWith('function') && /;\s*(\/\/.*)?$/.test(first)) return first;
  const end = /\n\}\)?;?\n/.exec(rest);
  return rest.slice(0, end.index + end[0].length - 1);
}
const VIEW = ['TEXT', 'el', 'para', 'secHead', 'keepIds', 'versionIn','keepWhole', 'host', 'anchor', 'foldable', 'ago', 'rowName', 'isGroup', 'patchTag', 'rowViews',
  'lineBadge', 'osBadge', 'riskCell', 'describe', 'titleCell', 'scoreCell', 'tagsCell', 'dateCell', 'evidenceCell', 'row', 'details', 'summary',
  'condition', 'idLine', 'factList', 'withEpss', 'tagLine', 'distroFold', 'cveList', 'foldedConditions', 'leadLine', 'shareLine', 'pageLink', 'reportLink',
  'easyPanel', 'easyAnswer', 'severityLine', 'backLine', 'commandLine', 'relativeFormats', 'relativeFormat', 'briefNote', 'cveMarks', 'fixList', 'foldRows', 'groupTag',
  'idMarks', 'epssOf', 'todoParts', 'detailBlocks', 'fixSection', 'detailSection', 'runNodes', 'withRuns', 'RUN_TAGS', 'dayFormats', 'dayFormat', 'linkOr', 'distroBox', 'creditLine', 'faces', 'laterNotice', 'stepValue', 'detailTable', 'detailList', 'officialLine',
  'epssBadge', 'listRise', 'epssBlock', 'setText', 'setHidden', 'EPSS_SHOWN', 'osPicks', 'panelCount']; // EPSS rise; panelCount's two lines run on
                                                                                                        // to activeFilters and pinCount, so those
                                                                                                        // come with it
class Node {
  constructor(tag) { Object.assign(this, { tagName: tag.toUpperCase(), childNodes: [], attrs: {}, dataset: {}, style: { setProperty(k, v) { this.css = `${k}:${v}`; } }, names: new Set() }); }
  get className() { return [...this.names].join(' '); }
  set className(v) { this.names = new Set(String(v).split(/\s+/).filter(Boolean)); }
  get classList() { const c = this.names; return { add: (...k) => k.forEach((x) => c.add(x)), remove: (...k) => k.forEach((x) => c.delete(x)), contains: (x) => c.has(x), toggle: (x, on) => (on ? c.add(x) : c.delete(x)) }; }
  get textContent() { return this.childNodes.map((c) => (typeof c === 'string' ? c : c.textContent)).join(''); }
  set textContent(v) { this.childNodes = v === '' || v == null ? [] : [String(v)]; }
  get children() { return this.childNodes.filter((c) => typeof c !== 'string'); }
  get childElementCount() { return this.children.length; }
  append(...k) { this.childNodes.push(...k.map((x) => (x instanceof Node ? x : String(x)))); }
  prepend(...k) { this.childNodes.unshift(...k.map((x) => (x instanceof Node ? x : String(x)))); }
  replaceChildren(...k) { this.childNodes = []; this.append(...k); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k] ?? null; }
  addEventListener() {}
  querySelector(sel) { const name = sel.slice(1); const find = (n) => n.children.find((c) => c.names.has(name)) || n.children.map(find).find(Boolean); return find(this) || null; }
  querySelectorAll() { return []; }
}
const heard = (n) => (typeof n === 'string' ? n : [n.title, n.attrs.title, n.attrs['aria-label'], ...n.childNodes.map(heard)].filter(Boolean).join(' '));
// FIRST's EPSS for the made-up documents' CVE: the page reads it beside the page, the Board from the same file (epssOf).
const EPSS = { score_date: '2026-12-02', model_version: 'v2025.03.14', cves: { 'CVE-2026-123158': { epss: '0.04812', percentile: '0.8912' } } };
const boardView = (defaultView) => {
  const ctx = { ...BOARD, defaultView, easyRows: { has: () => defaultView === 'easy' }, lang: 'ko', filter: { picks: [], query: '' }, URL, rowCount: 0, rowNames: new Map(), productCounts: null,
    fresh: new Set(), highlightedNow: { has: () => true }, openRow: null, openFolds: { has: () => true }, openTagLines: new Set(), openFixLists: new Set(), fullFailed: false,
    epssRises: [], incidents: [], weekSince: '', // board/epss-rises.json's list and the Incidents held (app.mjs main)
    ensureOthers: () => {}, ringSvg: () => new Node('svg'), epssDocs: { has: () => true, get: () => EPSS }, cweTable: CWE_NAMES, ensureCwe: () => Promise.resolve(),
    location: { hostname: 'patchticker.com', origin: 'https://patchticker.com' }, document: { createElement: (tag) => new Node(tag) } };
  const { row, foldRows, TEXT, epssBlock } = runInNewContext(`${VIEW.map(decl).join('\n')}\n({ row, foldRows, TEXT, epssBlock })`, ctx);
  // fold: the row as a member of an opened vendor fold, the fold's own row over it; closed: the row as the Board first
  // draws it, its panel not built; epss: another EPSS file (a kept page's)
  const drawn = (doc, lang, { pinned = false, query = '', vendor = '', fold = false, closed = false, epss = EPSS } = {}) => {
    // the one open row (app.mjs openRow): this one, keyed as row() keys it (rowKey; every row is a Highlight here)
    Object.assign(ctx, { lang, filter: { picks: [], query }, openRow: closed ? null : BOARD.rowKey(doc, ctx.highlightedNow, pinned), epssDocs: { has: () => true, get: () => epss } });
    return fold ? foldRows({ fold: 'openbsd', vendor: 'openbsd', incidents: [doc, DOCS['a command']] }) : [row(doc, pinned, vendor)];
  };
  const draw = (doc, lang, way) => drawn(doc, lang, way).map(heard).join(' ');
  return Object.assign(draw, { TEXT, drawn, ctx, epssBlock, row, foldRows });
};
// The row's own branches beside the 대처법 ones (DOCS), and kept fixtures with the markers put in (a group with CVE lines,
// distribution packages); the groups have no Japanese Summary, so they are drawn in ko and en.
const { summary: _, ...BARE } = BASE;
const groups = JSON.parse(readFileSync(new URL('fixtures/board/step4-groups.json', import.meta.url), 'utf8')).groups.map(({ full }) => full);
const distro = JSON.parse(readFileSync(new URL('fixtures/board/distro-case.json', import.meta.url), 'utf8'));
// 수정 현황's distribution groups, each case the brief names: six rows standing open; seven or more folded with one, two,
// three or no distribution with a not-fixed row (open, open, all closed, all closed); a late Ubuntu beside a fixed
// Debian and Alpine; several packages; releases with and without their distribution's name in front. Every document
// has a mitigation, so 대처법 ends naming the not-fixed distributions.
const dist = (name, label, state, pkg = 'openssh') => ({ distro: name, label, package: pkg, state, url: `https://example.org/${name}/${label.replace(/\W+/g, '-')}`,
  ...(state === 'fixed' ? { version: '1:1.0-1' } : {}), cves: ['CVE-2026-123158'] });
const rowsOf = (spec) => spec.flatMap(([name, states]) => states.map((state, k) => dist(name, `${name} ${k + 1}`, state)));
const withRows = (rows) => ({ ...made({}), distro_rows: rows, distro_credits: distro.one.distro_credits });
const DISTRO_ROWS = {
  'six distribution rows, open': withRows(rowsOf([['Ubuntu', ['not_fixed', 'not_fixed', 'fixed']], ['Debian', ['fixed', 'fixed', 'fixed']]])),
  'a late Ubuntu beside a fixed Debian and Alpine': withRows([dist('Debian', 'Debian 13 (trixie)', 'fixed'), dist('Debian', 'Debian 12 (bookworm)', 'fixed'),
    ...['26.04 LTS', '24.04 LTS', '22.04 LTS'].map((r) => dist('Ubuntu', `Ubuntu ${r}`, 'not_fixed')),
    { ...dist('Ubuntu', 'Ubuntu 26.10', 'fixed'), later: { version: '1:1.0-2', notice: 'USN-1-2' } }, // Its version unbroken on both
    ...['3.24', '3.23', '3.22'].map((r) => dist('Alpine', `Alpine ${r}`, 'fixed'))]),
  'two late distributions of seven rows': withRows(rowsOf([['Debian', ['not_fixed', 'fixed']], ['Alpine', ['fixed', 'fixed']], ['SUSE', ['not_fixed', 'wont_fix', 'fixed']]])),
  'three late distributions of seven rows': withRows(rowsOf([['Debian', ['not_fixed', 'fixed']], ['Ubuntu', ['not_fixed', 'not_fixed']], ['Red Hat', ['not_fixed', 'wont_fix', 'not_affected']]])),
  'no late distribution of seven rows': withRows(rowsOf([['Debian', ['fixed', 'fixed']], ['Alpine', ['fixed', 'not_affected', 'not_affected']], ['Red Hat', ['wont_fix', 'wont_fix']]])),
  'several packages, releases with and without their name': withRows([...['brotli', 'edk2', 'nodejs', 'python-brotlicffi'].map((p, k) => dist('Debian', 'Debian 13 (trixie)', k ? 'not_fixed' : 'fixed', p)),
    dist('Red Hat', 'RHEL 10', 'not_fixed', 'nodejs'), dist('Arch Linux', 'Arch Linux', 'fixed', 'brotli'), dist('SUSE', 'openSUSE Tumbleweed', 'not_affected', 'nodejs')]),
};
// A release group of forty CVEs as the Board holds one (CVE-2026-128305 had 568 CVEs and 58 CWE ids): twelve types,
// one outside the names table, three CVEs with none; every CVE scored, a table of fixed versions, the top CVE's
// vector; and one CVE with three types.
const BIG = Array.from({ length: 40 }, (_, k) => `CVE-2026-${2000 + k}`);
const TYPES = ['CWE-787', 'CWE-416', 'CWE-20', 'CWE-125', 'CWE-122', 'CWE-190', 'CWE-200', 'CWE-284', 'CWE-362', 'CWE-476', 'CWE-1999', 'CWE-59'];
const bigGroup = { ...made({ fixes: Array.from({ length: 11 }, (_, k) => ({ for: `Windows ${10 + k}`, version: `10.0.${k}` })) }, {}, {
  id: 'CVE-2026-2000', cves: BIG, top_cve: 'CVE-2026-2000', cvss: 9.8, patch_status: 'fixed',
  cve_scores: Object.fromEntries(BIG.map((c, k) => [c, { cvss: [9.8, 8.8, 7.8, 7.5, 6.5, 5.5, 4.3, 3.3][k % 8] }])),
  cve_facts: Object.fromEntries(BIG.map((c, k) => [c, {
    ...(k === 0 ? { vectors: [{ version: '3.1', score: 9.8, parts: { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' } }] } : {}),
    cwes: k >= 37 ? [] : [TYPES[k % 12], ...(k % 5 ? [] : [TYPES[(k + 3) % 12]])].map((id) => ({ cweId: id, description: id === 'CWE-1999' ? 'CWE-1999 A record\'s own text' : `${id} English` })) }])) }) };
// CVE-2026-128305, 568 CVEs, 58 CWE ids, 22 products, one a 66-character name, every CVE's own advisory and three in
// the list; CVE-2026-135314, 74 CVEs.
const LONG_NAME = 'winhttp.dll is a system dll it implements windows HTTP services API';
const trial = (n, types) => {
  const cves = Array.from({ length: n }, (_, k) => `CVE-2026-${130000 + k}`);
  const ids = Object.keys(CWE_NAMES).slice(0, types);
  const names = [...Array.from({ length: 21 }, (_, k) => `Windows Server 20${10 + k}`), LONG_NAME];
  return { ...made({ products: names, fixes: names.slice(0, 17).map((name, k) => ({ for: name, version: `10.0.${k}` })) }, {}, {
    id: cves[0], cves, top_cve: cves[0], cvss: 9.8, patch_status: 'fixed', products: [{ id: 'microsoft:windows_server', name: 'Windows Server 2010' }],
    mentions: [...[1, 2, 3].map((k) => ({ kind: 'advisory', url: `https://msrc.example/update-${k}` })), { kind: 'notice', url: 'https://boho.example/1' }],
    cve_links: Object.fromEntries(cves.map((c) => [c, [{ kind: 'advisory', url: `https://msrc.example/${c}` }]])),
    cve_texts: Object.fromEntries(cves.map((c, k) => [c, `Flaw ${k}.`])),
    cve_scores: Object.fromEntries(cves.map((c, k) => [c, { cvss: k % 9 ? [9.8, 8.8, 7.8, 7.5, 6.5, 5.5, 4.3, 3.3][k % 8] : null }])),
    cve_facts: Object.fromEntries(cves.map((c, k) => [c, { cwes: k % 13 ? [{ cweId: ids[k % types], description: 'x' }] : [] }])) }) };
};
// Each attacked CVE beside its own KEV day: the leading CVE listed after the group's earliest day.
const TWO_DAYS = { cves: ['CVE-2026-123158', 'CVE-2026-123159', 'CVE-2026-123160'], kev_date: '2026-11-07',
  kev_cves: { 'CVE-2026-123159': '2026-11-07', 'CVE-2026-123158': '2026-11-08' }, timeline: [{ point: 'kev_listed', date: '2026-11-07' }] };
const ROWS = { ...DOCS,
  'CVE-2026-128305: 568 CVEs, 58 CWE ids, 22 products': trial(568, 58),
  'CVE-2026-135314: 74 CVEs': trial(74, 9),
  'a release group of forty CVEs and twelve weakness types': bigGroup,
  'attacked CVEs of two KEV days': made({}, {}, TWO_DAYS),
  'an attacked CVE the source alone names': made({ exploited: true, exploited_source: 'https://example.org/attacks', exploited_cves: ['CVE-2026-123160'] }, {}, TWO_DAYS),
  'a group whose conditions name some of its CVEs': made({}, { conditions: ['CVE-2026-123159: the renderer process must first be compromised'] }, { cves: ['CVE-2026-123158', 'CVE-2026-123159', 'CVE-2026-123160'] }),
  'one CVE with three weakness types': made({}, {}, { cve_facts: { 'CVE-2026-123158': { cwes: ['CWE-79', 'CWE-89', 'CWE-22'].map((id) => ({ cweId: id, description: `${id} text` })) } } }),
  'no Summary yet (a quick title)': BARE,
  'a Summary with no title': made({}, { title: '' }),
  'public exploit code, a curator\'s pick': made({ poc_public: true }, {}, { kev: false, cvss: 7.5,
    mentions: [...BASE.mentions, { kind: 'curator', url: 'https://example.org/pick', title: 'A pick' }] }),
  'attacks a source reports': made({ exploited: true, exploited_source: 'https://example.org/attacks' }, {}, { kev: false }),
  'a vendor rating, no score': made({ severity: 'critical', severity_source: 'https://example.org/advisory' }, {}, { kev: false, cvss: null }),
  'distribution packages': { ...made({}), ...distro.group, cves: BASE.cves },
  // Every kind of 세부 정보 unit (a vector with its judge words and a second version, CWE ids in and outside the names
  // table, the group's scores, a distribution list, EPSS, the catalog's ransomware word and due day, the sources, a
  // Nuclei template), a KEV step of a day of its own, a group's NVD record, and devices with no fix known
  'every 세부 정보 kind': { ...made({ command: 'sudo apk upgrade openssh', devices: ['Archer AX21'] }, {}, {
    top_cve: 'CVE-2026-123158', patch_status: 'unpatched', cve_scores: { 'CVE-2026-123158': { cvss: 9.8 }, 'CVE-2026-99218': { cvss: 5.3 } },
    cve_facts: { 'CVE-2026-123158': { vectors: [{ version: '3.1', score: 9.8, parts: { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' } },
      { version: '4.0', score: 9.3 }], cwes: [{ cweId: 'CWE-287', description: 'CWE-287 Improper Authentication' }, { cweId: 'CWE-1999', description: 'CWE-1999 A record\'s <own> text' }] } },
    kev_fields: { 'CVE-2026-123158': { ransomware: 'Known', due: '2026-11-28' } },
    timeline: [{ point: 'published', date: '2026-11-05T10:00:00Z' }, { point: 'kev_listed', date: '2026-11-08' }, { point: 'first_seen', date: '2026-11-06T00:46:00Z' }],
    nuclei_templates: { 'CVE-2026-123158': ['https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/CVE-2026-123158.yaml'] },
    mentions: [...BASE.mentions, { kind: 'cve_record', url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-123158' }, { kind: 'writeup', url: 'https://example.org/write-up', title: 'A write-up' }] }),
  ...distro.group, cves: ['CVE-2026-123158', 'CVE-2024-1086', 'CVE-2026-99218'] },
  ...Object.fromEntries(groups.map((g) => [`group ${g.id}`, { ...g, quick_title: BASE.quick_title,
    summary: { ...g.summary, ...Object.fromEntries(['ko', 'en'].map((l) => [l, { ...g.summary[l], ...easy(l) }])) } }])),
  ...DISTRO_ROWS };
// A fixed line as it can be drawn: its text between the values put in, the short bits left out; a set of lines (the
// Easy risk words) line by line.
const partsOf = (lines) => lines.flatMap((v) => (v && typeof v === 'object' ? Object.values(v) : [v]))
  .flatMap((v) => (typeof v === 'function' ? v(...Array(Math.max(1, v.length)).fill('\u0001')) : String(v)).split('\u0001'))
  .map((s) => s.trim()).filter((s) => s.length >= 8);
const lineParts = (lang) => partsOf(Object.values(WORDS[lang].easy));
// app.mjs TEXT's own Easy-voice lines: every key that names the Easy view (/easy/i), but `easy` itself, the view
// switch's label, drawn in both views; and the Easy panel's lines whose keys do not say so (libraryHelp beside them,
// in the same voice), all read by the Easy view alone.
const EASY_TEXT = ['caution', 'versionHelp', 'libraryHelp'];
const textParts = (TEXT, lang) => partsOf(Object.keys(TEXT[lang]).filter((k) => (/easy/i.test(k) && k !== 'easy') || EASY_TEXT.includes(k))
  .map((k) => TEXT[lang][k]));
// Reads of WORDS.<lang>.easy (app.mjs easyAnswer, board.mjs fixesLead) while a row is drawn.
const counted = (draw) => {
  let reads = 0;
  const kept = LANGS.map((l) => [l, WORDS[l].easy]);
  for (const [l, easySet] of kept) Object.defineProperty(WORDS[l], 'easy', { configurable: true, enumerable: true, get: () => (reads++, easySet) });
  try { return [draw(), reads]; } finally {
    for (const [l, easySet] of kept) Object.defineProperty(WORDS[l], 'easy', { configurable: true, enumerable: true, writable: true, value: easySet });
  }
};
// 대처법's lines (board.mjs TODO) that say word for word what an Easy line says (the two voices meet there): the Normal
// view draws them as its own, so its Easy-line check leaves out exactly these, by name; no WORDS.easy read is allowed.
const SAME_WORDS = { ko: ['command', 'commandFor', 'version'], en: ['command', 'commandFor', 'fixedIn', 'setting', 'settingIn', 'version'],
  ja: ['command', 'commandFor', 'fixedIn', 'setting', 'settingIn', 'version'] };
const easyOnly = (lang) => {
  const shared = new Set(partsOf(SAME_WORDS[lang].map((k) => TODO[lang][k])));
  return lineParts(lang).filter((part) => !shared.has(part));
};
// and the one app.mjs Easy-panel line TODO says alike: the Japanese config warning (TEXT.ja.caution = TODO.ja.caution)
const SAME_TEXT = { ko: [], en: [], ja: ['caution'] };
const easyTextOnly = (TEXT, lang) => {
  const shared = new Set(partsOf(SAME_TEXT[lang].map((k) => TODO[lang][k])));
  return textParts(TEXT, lang).filter((part) => !shared.has(part));
};
// The opened panel says the one-line summary, calm, once, first in its body; the closed row never does; every other
// Easy field and line stays out.
test('the Board\'s Normal view: the opened panel says the one-line summary once, calm; no other Easy field or line', () => {
  const normal = boardView('normal');
  for (const lang of LANGS) {
    const alike = Object.keys(TODO[lang]).filter((k) => Object.hasOwn(WORDS[lang].easy, k) && said(TODO[lang][k]) === said(WORDS[lang].easy[k])).sort();
    assert.deepEqual(alike, SAME_WORDS[lang], `${lang}: the lines both voices say alike`);
    const alikeText = Object.keys(TODO[lang]).filter((k) => [...EASY_TEXT, 'noneEasy'].includes(k) && said(TODO[lang][k]) === said(normal.TEXT[lang][k])).sort();
    assert.deepEqual(alikeText, SAME_TEXT[lang], `${lang}: the app.mjs Easy lines TODO says alike`);
  }
  let drawn = 0;
  for (const [name, doc] of Object.entries(ROWS)) {
    for (const lang of name.startsWith('group ') ? ['ko', 'en'] : LANGS) {
      const ways = [{ pinned: true }, { pinned: false }, { query: doc.cves.at(-1), vendor: 'OpenSSH' }, { fold: true }];
      for (const way of ways) {
        const [text, reads] = counted(() => normal(doc, lang, way));
        const at = `${name}, ${lang}, ${JSON.stringify(way)}`;
        assert.ok(text.includes(normal.TEXT[lang].report), `${at}: the panel was drawn to its last line: ${text}`);
        assert.ok(!text.includes(MARK), `${at}: an Easy field: ${text}`);
        // once in the opened panel of an Incident with a Summary, calm, and nowhere else; one row open at a time, so in a
        // fold the member keyed as the drawn one (a made-up member sharing its id opens with it)
        const panels = (way.fold ? [doc, DOCS['a command']] : [doc]).filter((d) => d.summary && d.id === doc.id).length;
        assert.equal(count(text, ONE), panels, `${at}: the one-line summary: ${text}`);
        assert.equal(count(text, calm(lang)), panels, `${at}: the one-line summary, calm: ${text}`);
        assert.equal(reads, 0, `${at}: WORDS.${lang}.easy was read`);
        // a kept group's own Summary can say the same words ("… 이상으로 업데이트하세요."): its rows rest on the reads above
        if (!name.startsWith('group ')) for (const part of easyOnly(lang)) assert.ok(!text.includes(part), `${at}: the Easy line "${part}": ${text}`);
        for (const part of easyTextOnly(normal.TEXT, lang)) assert.ok(!text.includes(part), `${at}: app.mjs's Easy line "${part}": ${text}`);
        drawn += 1;
      }
      const closed = normal(doc, lang, { closed: true });
      assert.ok(!closed.includes(ONE) && !closed.includes(MARK), `${name}, ${lang}, closed: ${closed}`);
      // a row with no Summary yet has no page to follow: its panel keeps the facts it had (EPSS among them), no 세부 정보
      if (!doc.summary) {
        const brief = normal(doc, lang);
        assert.ok(brief.includes('EPSS') && !brief.includes(WORDS[lang].detail.head), `${name}, ${lang}: ${brief}`);
      }
    }
  }
  assert.ok(drawn > 100, String(drawn));
  // 목록 복사 (board.mjs listTable): the copied list, shown in a field when the clipboard is blocked
  for (const lang of LANGS) {
    for (const format of ['md', 'csv']) {
      const copied = BOARD.listTable(Object.values(ROWS), format, lang, (i) => `https://patchticker.com/i/${i.id}`);
      assert.ok(copied.includes('Title') && !copied.includes(MARK) && !copied.includes(ONE), `${lang} ${format}: ${copied}`);
    }
  }
  // the same instrument sees the Easy view's fields and lines, so the checks above can fail
  const easyView = boardView('easy');
  for (const lang of LANGS) {
    const [text, reads] = counted(() => easyView(DOCS['a command'], lang));
    assert.ok(text.includes(MARK) && text.includes(ONE), `Easy view ${lang}: ${text}`);
    assert.ok(reads > 0 && lineParts(lang).some((part) => text.includes(part)), `Easy view ${lang}: its fixed lines`);
    assert.ok(textParts(easyView.TEXT, lang).some((part) => text.includes(part)), `Easy view ${lang}: app.mjs's Easy lines`);
  }
});

// The Easy view's plan: one severity line by level and evidence, the skip line by the Summary's library field, no CVE
// fold, the vendor's and 보호나라's notices as its only links, and the way back last; its facts the Normal view's, row
// for row.
test('the Board\'s Easy view: its severity line for each level and evidence, its skip line, its facts, its links, the way back last', () => {
  const view = boardView('easy');
  const normal = boardView('normal');
  const rows = (dl) => dl.children.map((c) => `${c.tagName} ${c.textContent}`);
  const links = [...BASE.mentions, { kind: 'writeup', url: 'https://example.org/write-up' }, { kind: 'notice', url: 'https://boho.example/1' },
    { kind: 'discussion', url: 'https://example.org/talk' }, { kind: 'cve_record', url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-123158' }];
  const cases = [['attack', made({})], ['highest', made({}, {}, { kev: false })], ['highest', made({ poc_public: true }, {}, { kev: false })],
    ['highPoc', made({ poc_public: true }, {}, { kev: false, cvss: 7.5 })], ['high', made({}, {}, { kev: false, cvss: 7.5 })],
    ['noticePoc', made({ poc_public: true }, {}, { kev: false, cvss: 5 })], ['notice', made({}, {}, { kev: false, cvss: 5, cves: BIG.slice(0, 3), mentions: links })],
    ['pending', made({}, {}, { kev: false, cvss: null })], ['pending', made({ poc_public: true, library: true }, {}, { kev: false, cvss: null })]];
  const hrefs = (n) => (typeof n === 'string' ? [] : [...(n.href ? [n.href] : []), ...n.childNodes.flatMap(hrefs)]);
  for (const lang of LANGS) {
    for (const [key, doc] of cases) {
      const at = `${key} ${lang} ${doc.cvss} ${doc.summary.poc_public}`;
      const panel = findClass(view.drawn(doc, lang)[0], 'details');
      assert.equal(findClass(panel, 'easy-risk')?.textContent ?? null, key && view.TEXT[lang].easySeverity[key], at);
      assert.equal(findClass(panel, 'easy-risk')?.names.has('kev') ?? false, key === 'attack', at);
      assert.equal(findClass(panel, 'easy-skip').textContent, view.TEXT[lang].easySkip[doc.summary.library ? 'part' : 'product'], at);
      assert.ok(!findClass(panel, 'cve-fold') && !findClass(panel, 'lead'), at);
      const facts = findClass(panel, 'facts');
      assert.ok(facts && facts.children.length >= 2, at); // the CVE row at least (Score pending has no score row)
      assert.deepEqual(rows(facts), rows(findClass(normal.drawn(doc, lang)[0], 'facts')), at);
      assert.ok(findClass(panel, 'p-top').children.includes(facts), at); // in the facts cell, beside the ring and the tags
      const top = panel.children.findIndex((c) => c.names.has('p-top'));
      assert.ok(panel.children[top + 1].names.has('easy-lead'), at); // the headline first under it
      const shown = hrefs(findClass(panel, 'mentions'));
      assert.deepEqual(shown, doc.mentions.filter((m) => ['advisory', 'notice'].includes(m.kind)).map((m) => m.url), at);
      assert.equal(panel.children.at(-1).className, 'easy-back', at);
      assert.equal(panel.children.at(-1).textContent, view.TEXT[lang].easyBack, at);
    }
  }
});

// An Incident with no conditions has no 이럴 때에 해당돼요 heading or list, but its skip line still stands, before 지금 할 일.
// With conditions: the heading, the conditions, then the skip line closing the box, then 지금 할 일.
test('the Board\'s Easy view: the skip line closes the conditions box, and stands alone without conditions', () => {
  const view = boardView('easy');
  for (const lang of LANGS) {
    for (const library of [false, true]) {
      const t = view.TEXT[lang];
      const panel = findClass(view.drawn(made({ library }, { conditions: [], easy_conditions: [] }), lang)[0], 'details');
      const heads = panel.children.filter((c) => c.names.has('sec-head')).map((c) => c.textContent);
      assert.ok(!heads.includes(t.easyWhen.replace(/[:：]\s*$/, '')) && !findClass(panel, 'cond-list') && !findClass(panel, 'conditions'), lang);
      const skip = panel.children.findIndex((c) => c.names.has('easy-skip'));
      assert.equal(panel.children[skip]?.textContent, t.easySkip[library ? 'part' : 'product'], lang);
      assert.equal(panel.children[skip - 1].className, 'easy-lead', lang);
      assert.equal(panel.children[skip + 1].textContent, t.easyTodo, lang);
      for (const conditions of [['one condition'], ['one condition', 'another']]) {
        const box = findClass(view.drawn(made({ library }, { conditions, easy_conditions: [] }), lang)[0], 'details').children;
        const head = box.findIndex((c) => c.textContent === t.easyWhen.replace(/[:：]\s*$/, ''));
        const at = `${lang} ${library} ${conditions.length}`;
        assert.ok(head >= 0 && box[head].names.has('sec-head'), at);
        assert.equal(box[head + 1].className, conditions.length > 1 ? 'cond-list' : 'conditions', at);
        assert.equal(box[head + 2].className, 'easy-skip', at);
        assert.equal(box[head + 2].textContent, t.easySkip[library ? 'part' : 'product'], at);
        assert.equal(box[head + 3].textContent, t.easyTodo, at);
      }
    }
  }
});

// The Board is the source and the Incident page reads it. The documents: the made-up ones and the kept fixtures above
// (ko, en, ja; the groups have no Japanese Summary), and every page document the site holds (web/data/pages, with its
// EPSS file; none in a fresh checkout), in the three languages (Japanese as the page reads it).
const pageNow = (doc) => Math.max(NOW, Date.parse(doc.first_seen) + 864e5); // within the page's days
const keptDocs = () => {
  const dir = new URL('../web/data/', import.meta.url);
  if (!existsSync(new URL('pages/', dir))) return [];
  const read = (key) => { try { return readFileSync(new URL(key, dir), 'utf8'); } catch { return null; } };
  const files = { get: async (key) => { const text = read(key); return text === null ? null : { text: async () => text }; } };
  return readdirSync(new URL('pages/', dir)).filter((f) => f.endsWith('.json')).map((f) => {
    const slug = f.slice(0, -5);
    const epss = read(`epss/${f}`);
    return { slug, text: read(`pages/${f}`), epss: epss && JSON.parse(epss), store: files, now: Date.parse('2026-12-07T00:00:00Z') };
  });
};
// each case: a name, the language, the document as that language reads it, the page's HTML, and the EPSS file
async function* cases() {
  for (const [name, doc] of Object.entries(ROWS)) {
    if (!doc.summary) continue; // a page needs a Summary (a quick title is the Board's alone)
    for (const lang of name.startsWith('group ') ? ['ko', 'en'] : LANGS) {
      const res = await pageResponse(store({ [`pages/${doc.id}.json`]: doc, [`epss/${doc.id}.json`]: EPSS }), lang, doc.id, pageNow(doc));
      assert.equal(res.status, 200, `${name} ${lang}`);
      yield { name, lang, doc, html: await res.text(), epss: doc.id === 'CVE-2026-123158' ? EPSS : null };
    }
  }
  for (const kept of keptDocs()) {
    for (const lang of LANGS) {
      const res = await pageResponse(kept.store, lang, kept.slug, kept.now);
      if (res.status !== 200) continue; // a kept document past its days or off the Board has no page to compare
      yield { name: kept.slug, lang, doc: JSON.parse(kept.text, lang === 'ja' ? BOARD.withJapanese : undefined), html: await res.text(), epss: kept.epss };
    }
  }
}

// 세부 정보, markup and all: the panel's section (h4/h5 under the row's h3) is the page's (h2/h3), from the one maker. a
// link's address and its new tab, a fold's open
const attrs = (n) => (n.tagName === 'A' ? ` href="${escapeXml(n.href)}" target="${n.target}" rel="${n.rel}"` : '') + (n.open ? ' open' : '');
// A band's bar, out of a screen reader's way, its width a style property
const hidden = (n) => `${n.attrs['aria-hidden'] ? ` aria-hidden="${n.attrs['aria-hidden']}"` : ''}${n.style.css ? ` style="${n.style.css}"` : ''}`;
// a part a browser's page translation leaves alone (translate = false)
const markup = (n) => (typeof n === 'string' ? escapeXml(n) : `<${n.tagName.toLowerCase()}${n.className ? ` class="${n.className}"` : ''}${n.translate === false ? ' translate="no"' : ''}${n.lang ? ` lang="${n.lang}"` : ''}${hidden(n)}${attrs(n)}>${n.childNodes.map(markup).join('')}</${n.tagName.toLowerCase()}>`);
const findClass = (n, name) => (typeof n === 'string' ? null : n.names.has(name) ? n : n.childNodes.map((c) => findClass(c, name)).find(Boolean) || null);
test('the Board\'s opened row draws the page\'s 세부 정보 exactly, in every language', async () => {
  const normal = boardView('normal');
  let compared = 0;
  for await (const { name, lang, doc, html, epss } of cases()) {
    const head = `<h2 class="sec-head">${WORDS[lang].detail.head}</h2>`;
    const page = html.includes(head) ? html.slice(html.indexOf(head), html.indexOf('\n', html.indexOf(head))) : '';
    const box = findClass(normal.drawn(doc, lang, { pinned: false, epss })[0], 'detail-box');
    const panel = box.childNodes.map(markup).join('').replace(/<(\/?)h4\b/g, '<$1h2').replace(/<(\/?)h5\b/g, '<$1h3');
    assert.equal(panel, page, `${name} ${lang}`);
    if (page) compared += 1;
  }
  assert.ok(compared > 10, String(compared));
});

// The opened row's foot says 공유 with the share glyph, named by what it shares, the word inside its name, in the three
// languages; its 복사됨 stamp a second face in it, so a stamp keeps its width.
test("the opened row's share button reads 공유 with the share glyph, named by what it shares", () => {
  const normal = boardView('normal');
  for (const lang of ['ko', 'en', 'ja']) {
    const share = findClass(normal.drawn(DOCS['a command'], lang)[0], 'share');
    const button = share.children.find((c) => c.tagName === 'BUTTON');
    const [word, stamp] = button.children;
    assert.deepEqual([word.textContent, word.innerHTML, stamp.textContent, button.attrs['aria-label'], button.className],
      [WORDS[lang].share, BOARD.SHARE_ICON, WORDS[lang].copied, WORDS[lang].shareLabel, 'btn faces'], lang);
    assert.ok(WORDS[lang].shareLabel.includes(WORDS[lang].share), lang); // the visible word in the name (label in name)
  }
  assert.deepEqual(['ko', 'en', 'ja'].map((l) => WORDS[l].share), ['공유', 'Share', '共有']);
});

// One row open at a time: the Board's one open key (app.mjs openRow) opens the row keyed so and no other: a
// Highlight's pinned copy and its own list copy apart (rowKey), and in an opened vendor fold only the member it
// names; a key no drawn row has (a filter hides that row) opens nothing. What a click does (the other row closing,
// the hold) needs a browser.
test('one row open at a time: the open key opens the Highlight or its list copy, never both, and one member of a fold', () => {
  const { ctx, row, foldRows } = boardView('normal');
  const [a, b] = [DOCS['a command'], groups[0]];
  assert.notEqual(a.id, b.id);
  const opened = (li) => li.children[0].children[0].getAttribute('aria-expanded') === 'true' && li.children[1].hidden === false;
  Object.assign(ctx, { lang: 'ko', highlightedNow: new Set([a]), openRow: a.id });
  assert.deepEqual([opened(row(a, true)), opened(row(a, false))], [true, false]); // the 주요 사건 band's copy
  ctx.openRow = `list:${a.id}`;
  assert.deepEqual([opened(row(a, true)), opened(row(a, false))], [false, true]); // the list's copy
  Object.assign(ctx, { highlightedNow: new Set(), openRow: b.id }); // a Highlight never folds: members key by their ids
  const [fold] = foldRows({ fold: 'openbsd', vendor: 'openbsd', incidents: [a, b] });
  assert.deepEqual(fold.children[1].children[0].children.map(opened), [false, true]);
  ctx.openRow = 'CVE-1999-0001'; // drawn nowhere: nothing opens, and drawing does not forget it
  assert.deepEqual([opened(row(a, false)), opened(row(b, false)), ctx.openRow], [false, false, 'CVE-1999-0001']);
});

// The open row is written in four places only, so a redraw (typing, a filter, the language, a refresh, render()) never
// changes it: a row a search or filter hides stays the open one and comes back open when that is cleared, until another
// row is opened. A click opening a row closes the open one through that row's own button first (its fold, its
// aria-expanded), its hold let go. 모두 펼치기 / 모두 접기 is gone: no button, no words, no code.
test('the open row is written by a reload, an #i= entry, a fold closing and a click only; 모두 펼치기 is gone', () => {
  const writers = [];
  let fn = '';
  for (const line of app.split('\n')) {
    fn = /^(?:async )?function (\w+)/.exec(line)?.[1] ?? fn;
    if (/\bopenRow = /.test(line) && !line.startsWith('let openRow')) writers.push(fn);
  }
  assert.deepEqual(writers, ['main', 'openLinked', 'foldRows', 'row', 'row']);
  assert.match(app, /\n {4}if \(other\) \{\n {6}letGo\(\);\n[^}]*\n {6}other\.click\(\);\n {4}\}\n/);
  assert.match(app, /\n {6}if \(members\.some\(\(i\) => i\.id === openRow\)\) \{\n {8}if \(held\?\.key === openRow\) letGo\(\);\n {8}openRow = null;\n/);
  const html = readFileSync(new URL('../web/index.html', import.meta.url), 'utf8');
  for (const gone of ['expand-all', 'expandAll', 'collapseAll', 'allOpen', 'visibleIds']) assert.ok(!app.includes(gone) && !html.includes(gone), gone);
  for (const gone of ['모두 펼치기', '모두 접기']) assert.ok(!app.includes(gone), gone);
});

// D: every information part the page draws is in the Board's Normal opened row (the row with its panel): the one-line
// summary, 대처법 whole, 요약, 해당 조건, 세부 정보 whole, each facts row's value and every http(s) link. The page's own parts are
// left out by name: its chrome (the product's other Incidents and pages, the day link, the share line) and its fixed
// versions' CSS-only "N more" control. A facts value holding a time is held by the same instant in the row (the
// page's text before its script is the server's zone); a Highlight's strip says the KEV row in its own form ("CISA
// KEV 등재 2026-11-07", app.mjs evidenceCell).
const ENT = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };
const unescape = (s) => s.replace(/&(#x?[0-9a-f]+|\w+);/gi, (m, e) => (e[0] === '#' ? String.fromCodePoint(/^#x/i.test(e) ? parseInt(e.slice(2), 16) : Number(e.slice(1))) : ENT[e] ?? m));
const flat = (s) => s.replace(/\s+/g, ' ').trim(); // a no-break space reads as a space
const LEAF = 'p|li|dd|dt|h2|h3|summary|caption|th|td'; // The tables' cells and caption, the lists' labels
function pageParts(html) {
  const lead = /<p class="lead">([\s\S]*?)<\/p>/.exec(html.split('<div class="details">')[0])?.[1];
  const body = html.slice(html.indexOf('<div class="details">'), html.indexOf('<p class="share">'))
    .replace(/<p class="others">[\s\S]*?<\/p>/g, '').replace(/<ul class="mentions related">[\s\S]*?<\/ul>/g, '')
    .replace(/<h2 class="sec-head">(관련 사건|Related incidents|関連インシデント)<\/h2>/g, '') // over the site's own links, some the
                                                                                   // page's alone
    .replace(/<span class="sr-only">[\s\S]*?<\/span>/g, '').replace(/<details class="models fix-more">[\s\S]*?<\/details>/g, '');
  const leaf = new RegExp(String.raw`<(${LEAF})\b[^>]*>((?:(?!<(?:${LEAF}|ul|dl|div|details)\b)[\s\S])*?)<\/\1>`, 'g');
  const blocks = [...body.matchAll(leaf)].map((m) => ({ text: flat(unescape(m[2].replace(/<[^>]+>/g, ''))),
    times: [...m[2].matchAll(/<time[^>]*datetime="([^"]+)"/g)].map((x) => x[1]) })).filter((b) => b.text);
  const links = [...body.matchAll(/<a [^>]*href="([^"]+)"/g)].map((m) => unescape(m[1])).filter((h) => /^https?:/.test(h));
  return { lead: lead ? flat(unescape(lead.replace(/<[^>]+>/g, ''))) : '', blocks, links };
}
function rowParts(nodes) {
  const text = [];
  const links = [];
  const times = [];
  const walk = (n) => {
    if (typeof n === 'string') return void text.push(n);
    if (n.names.has('sr-only')) return;
    if (n.href) links.push(n.href);
    if (n.dateTime) times.push(n.dateTime);
    n.childNodes.forEach(walk);
  };
  nodes.forEach(walk);
  return { text: flat(text.join('')), links, times };
}
// No symbol as a text character (arrows, check marks, warning signs, shapes, dingbats, emoji) in any page's text, its
// <title> included; a mark is an inline SVG beside its word.
const SYMBOLS = /[\u2190-\u21FF\u2300-\u23FF\u25A0-\u27BF\u2B00-\u2BFF\u{1F300}-\u{1FAFF}]/u;
test('no page writes a symbol as a text character, in every language', async () => {
  let checked = 0;
  for await (const { name, lang, html } of cases()) {
    const text = unescape(html.replace(/<(script|style|svg)\b[\s\S]*?<\/\1>/g, '').replace(/<[^>]+>/g, ' '));
    assert.doesNotMatch(text, SYMBOLS, `${name} ${lang}`);
    checked += 1;
  }
  assert.ok(checked > 0);
});

test('the page never shows what the Board\'s Normal opened row does not, in every language', async () => {
  const normal = boardView('normal');
  let checked = 0;
  for await (const { name, lang, doc, html, epss } of cases()) {
    const page = pageParts(html);
    for (const pinned of [false, true]) {
      const row = rowParts(normal.drawn(doc, lang, { pinned, epss }));
      const at = `${name} ${lang}${pinned ? ' pinned' : ''}`;
      if (page.lead) assert.ok(row.text.includes(page.lead), `${at}: the one-line summary "${page.lead}"`);
      for (const b of page.blocks) {
        const held = row.text.includes(b.text) || (b.times.length && b.times.every((t) => row.times.some((r) => Date.parse(r) === Date.parse(t))))
          || (pinned && row.text.includes(b.text.replace(' · ', ' ')));
        assert.ok(held, `${at}: "${b.text}"`);
      }
      for (const link of page.links) assert.ok(row.links.includes(link), `${at}: the link ${link}`);
      checked += 1;
    }
  }
  assert.ok(checked > 40, String(checked));
});

// Each attacked CVE beside its own KEV day: the opened row's 공격 발생 fact in both views, its ids left by page
// translation, and a Highlight's strip, which gives the leading CVE's own day.
test('the opened row gives each attacked CVE its own KEV day, the strip the leading CVE\'s', () => {
  const doc = ROWS['attacked CVEs of two KEV days'];
  for (const view of [boardView('normal'), boardView('easy')]) {
    for (const lang of LANGS) {
      const [li] = view.drawn(doc, lang, { pinned: true });
      assert.equal(findClass(li, 'c-ev').textContent, `${WORDS[lang].kevListed} 2026-11-08`, lang);
      const kids = findClass(li, 'facts').children;
      const value = kids[kids.findIndex((c) => c.tagName === 'DT' && c.textContent === WORDS[lang].kevReason) + 1];
      assert.equal(value.textContent, `${WORDS[lang].kevListed} · 2026-11-08\u00a0CVE-2026-123158 · 2026-11-07\u00a0CVE-2026-123159`, lang);
      assert.deepEqual(value.children.map((c) => [c.className, c.translate]), [['nw', undefined], ['nw', false], ['nw', undefined], ['nw', false]], lang);
      assert.ok(!kids.some((c) => c.tagName === 'DT' && c.textContent === WORDS[lang].kevListed), lang); // no second row from the timeline
    }
  }
});

// The timeline's rows of the page's facts (처음 게시, CISA KEV 등재, 처음 확인), each time as the page's LOCAL_TIME script
// writes it in this process's zone, are the Normal opened row's, label and text, in order, in every language.
const scriptTime = (dateTime) => {
  const t = { dateTime, textContent: '' };
  runInNewContext(LOCAL_TIME, { document: { querySelectorAll: () => [t] } });
  return t.textContent;
};
test("the opened row draws the page's timeline rows, 처음 게시 among them, as the page does, in every language", async () => {
  const normal = boardView('normal');
  let published = 0;
  for await (const { name, lang, doc, html, epss } of cases()) {
    const t = PAGE_TEXT[lang];
    const steps = new Set([t.publishedStep, t.kevListed, t.firstSeenStep]);
    const facts = /<dl class="facts">([\s\S]*?)<\/dl>/.exec(html)?.[1] || '';
    const page = [...facts.matchAll(/<dt>([^<]*)<\/dt><dd>([\s\S]*?)<\/dd>/g)].map(([, k, v]) => [unescape(k),
      flat(unescape(v.replace(/<time datetime="([^"]+)">[^<]*<\/time>/g, (_, at) => scriptTime(at)).replace(/<[^>]+>/g, '')))]).filter(([k]) => steps.has(k));
    const dl = findClass(normal.drawn(doc, lang, { epss })[0], 'facts');
    const kids = dl ? dl.children : [];
    const row = kids.flatMap((c, n) => (c.tagName === 'DT' ? [[c.textContent, flat(kids[n + 1].textContent)]] : [])).filter(([k]) => steps.has(k));
    assert.deepEqual(row, page, `${name} ${lang}`);
    if (page.some(([k]) => k === t.publishedStep)) published += 1;
  }
  assert.ok(published >= LANGS.length, String(published)); // at least one per language
});

// 세부 정보's products sentence went, so the operating systems a Source gave must still be on the page and in the opened
// row: each is a tag of the 제품 line, before the products, on both.
test('every operating system of an Incident stays in the 제품 line of the page and of the opened row', async () => {
  const normal = boardView('normal');
  let seen = 0;
  for await (const { name, lang, doc, html, epss } of cases()) {
    const page = html.includes('<div class="p-prod">') ? html.slice(html.indexOf('<div class="p-prod">'), html.indexOf('</div></div>', html.indexOf('<div class="p-prod">'))) : '';
    const row = findClass(normal.drawn(doc, lang, { epss })[0], 'p-prod');
    for (const os of BOARD.rowPlatforms(doc)) {
      assert.ok(page.includes(`<span class="ln-t">${escapeXml(os)}</span>`), `${name} ${lang}: the page's 제품 line lacks ${os}`);
      assert.ok(row?.textContent.includes(os), `${name} ${lang}: the opened row's 제품 line lacks ${os}`);
      seen += 1;
    }
  }
  assert.ok(seen > 10, String(seen));
});

// The source cannot bring it back either: no code under edge/ or functions/ names an Easy field or helper, and no
// string of their word tables ends in "!".
const files = (dir) => readdirSync(new URL(`../${dir}/`, import.meta.url)).flatMap((n) => {
  const path = `${dir}/${n}`;
  return statSync(new URL(`../${path}`, import.meta.url)).isDirectory() ? files(path) : /\.m?js$/.test(n) ? [path] : [];
});
// Comments out (a block, or // after a line start or a space: never the // of an address in a string).
const code = (path) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');
test('no file under edge/ or functions/ names an Easy field or helper, or ends a string in "!"', () => {
  const all = [...files('edge'), ...files('functions')];
  assert.ok(all.length > 20, all.join(' '));
  for (const path of all) {
    const text = code(path);
    assert.doesNotMatch(text, /\beasy/i, path);
    assert.doesNotMatch(text, /[!！]['"`]/, path);
  }
});

// A line as it reads: a word function called with a count and a word.
const said = (v) => { try { return typeof v === 'function' ? v(...Array.from({ length: Math.max(1, v.length) }, (_, k) => (k ? 'x' : 2))) : v; } catch { return ''; } };
const EASY_VOICE = /(?:어요|해요)\.$|[!！]$/;
// The 대처법 table and every line of the page's words (edge/page.mjs TEXT, the Board's WORDS it spreads included; the
// nested `easy` object is not a line, and the source scan above keeps edge/ from reading it).
test('no fixed line of the page\'s words ends in the Easy voice ("어요.", "해요.", "!")', () => {
  for (const lang of LANGS) {
    const lines = [...Object.values(TODO[lang]), ...Object.values(PAGE_TEXT[lang])].map(said).filter((v) => typeof v === 'string');
    assert.ok(lines.length > 60, lang);
    for (const line of lines) assert.doesNotMatch(line, EASY_VOICE, `${lang}: ${line}`);
  }
});

// The Board's words: the Easy view's own lines sit under WORDS.<lang>.easy, so whatever takes WORDS (the page's TEXT,
// the Board's Normal view) takes no Easy line with it. Every top-level line is in the Normal voice, and no line ends
// in "!", under `easy` included.
const leaves = (o) => Object.entries(o).flatMap(([k, v]) => (k === 'easy' ? [] : v && typeof v === 'object' && !Array.isArray(v) ? leaves(v) : [said(v)]));
test('the Board\'s WORDS: the top level speaks the Normal voice, and no line ends in "!"', () => {
  for (const lang of LANGS) {
    const top = Object.values(WORDS[lang]).map(said).filter((v) => typeof v === 'string');
    assert.ok(top.length > 30, lang);
    for (const line of top) assert.doesNotMatch(line, EASY_VOICE, `${lang}: ${line}`);
    for (const line of leaves(WORDS[lang]).filter((v) => typeof v === 'string')) assert.doesNotMatch(line, /[!！]$/, `${lang}: ${line}`);
    for (const line of Object.values(WORDS[lang].easy).map(said).filter((v) => typeof v === 'string')) assert.doesNotMatch(line, /[!！]$/, `${lang} easy: ${line}`);
  }
});

// EPSS rise: the closed row's "· EPSS" mark, the opened row's and the Incident page's EPSS fact (the badge alone with
// a rise; a row with a Summary and its page show none without one, today's score being 세부 정보's), and the gutter
// block's entries from board/epss-rises.json, in every language. The amount is now - was as recorded: today's score
// (0.9 here) never makes it.
const CALM = { ...made({}), kev: false, kev_date: undefined }; // the made-up document, not attacked
const RISEN = { ...EPSS, cves: { 'CVE-2026-123158': { epss: '0.9', percentile: '0.99', was: '0.31', now: '0.61', was_date: '2026-12-01', now_date: '2026-12-02' } } };
const AMOUNT = { ko: '+30%p', en: '+30 pts', ja: '+30pt' };
const RISE = { slug: SLUG, id: CALM.id, cve: CALM.cves[0], was: '0.31', now: '0.61', was_date: '2026-12-01', now_date: '2026-12-02' };
const badgeOf = (n) => findClass(n, 'epss-badge');
const factValue = (li, label) => { const kids = findClass(li, 'facts')?.children || []; const at = kids.findIndex((c) => c.tagName === 'DT' && c.textContent === label); return at < 0 ? null : kids[at + 1]; };
test('the EPSS rise badge on the closed row, the opened row and the page says now - was, never on an attacked Incident', async () => {
  assert.ok(!BOARD.isExploited(CALM) && BOARD.isExploited(BASE));
  const normal = boardView('normal');
  for (const lang of LANGS) {
    const words = BOARD.epssWords(BOARD.epssRiseOf(RISE), lang);
    normal.ctx.epssRises = [RISE];
    const up = findClass(normal.drawn(CALM, lang, { closed: true, epss: RISEN })[0], 'epss-up');
    assert.equal(up?.childNodes[0].textContent, '· EPSS', lang);
    assert.equal(badgeOf(up).childNodes[0].textContent, AMOUNT[lang]);
    assert.equal(badgeOf(up).title, words.title);
    assert.equal(findClass(badgeOf(up), 'sr-only').textContent, ` ${words.said}`);
    // the opened row: the EPSS fact's value is the badge alone, from the page's file
    const value = factValue(normal.drawn(CALM, lang, { epss: RISEN })[0], 'EPSS');
    assert.equal(value?.childNodes.length, 1, lang);
    assert.equal(badgeOf(value).childNodes[0].textContent, AMOUNT[lang]);
    // no rise in the file, or attacked: no EPSS fact on a row with a Summary; attacked or a value that is no rise: no mark
    assert.equal(factValue(normal.drawn(CALM, lang, { epss: EPSS })[0], 'EPSS'), null);
    assert.equal(factValue(normal.drawn(BASE, lang, { epss: RISEN })[0], 'EPSS'), null);
    normal.ctx.epssRises = [{ ...RISE, id: BASE.id }];
    assert.equal(findClass(normal.drawn(BASE, lang, { closed: true })[0], 'epss-up'), null);
    for (const bad of [{ ...RISE, now: '0.31' }, { ...RISE, now: '0.2' }, { ...RISE, now: 'x' }, { ...RISE, was: '' }, { ...RISE, now: 2 }]) {
      normal.ctx.epssRises = [bad];
      assert.equal(findClass(normal.drawn(CALM, lang, { closed: true })[0], 'epss-up'), null, JSON.stringify(bad));
    }
    normal.ctx.epssRises = [];
    // the page's top facts, as the opened row's
    const page = async (doc, epss) => (await (await pageResponse(store({ [`pages/${doc.id}.json`]: doc, [`epss/${doc.id}.json`]: epss }), lang, doc.id, pageNow(doc))).text());
    const facts = (html) => /<dl class="facts">([\s\S]*?)<\/dl>/.exec(html)[1];
    const risen = facts(await page(CALM, RISEN));
    assert.ok(risen.includes(`<dt>EPSS</dt><dd><span class="fix-tag epss-badge" title="${escapeXml(words.title)}"><svg`), lang);
    assert.ok(risen.includes(`<span>${escapeXml(AMOUNT[lang])}</span><span class="sr-only"> ${escapeXml(words.said)}</span></span></dd>`), lang);
    for (const [doc, epss] of [[CALM, EPSS], [BASE, RISEN]]) assert.ok(!facts(await page(doc, epss)).includes('EPSS'), lang);
  }
});

test('EPSS 상승 draws at most five entries from the list file itself, an Incident not loaded too, none attacked or with no rise; only with no filter, whatever the Highlights', () => {
  const normal = boardView('normal');
  const nodes = Object.fromEntries(['epss-rises', 'epss-head', 'epss-line', 'epss-note', 'epss-list'].map((id) => [id, new Node('div')]));
  const r = (n, extra = {}) => ({ slug: `s${n}`, id: `CVE-2026-9${n}`, cve: `CVE-2026-9${n}`, was: '0.1', now: '0.5', ...extra });
  // 1 loaded and attacked, 2 no rise; 3 to 9 not loaded (an older month)
  const none = BOARD.filterFromQuery('');
  // a week with no Highlight: the one loaded Incident is attacked but its rise is left out, nothing else is held
  Object.assign(normal.ctx, { updated: '2026-12-13T00:00:00Z', filter: none, $: (id) => nodes[id], incidents: [{ ...BASE, id: 'CVE-2026-91' }], epssRises: [r(1), r(2, { now: '0.1' }), ...[3, 4, 5, 6, 7, 8, 9].map((n) => r(n))] });
  for (const lang of LANGS) {
    normal.ctx.lang = lang;
    normal.epssBlock();
    assert.equal(nodes['epss-rises'].hidden, false);
    assert.equal(nodes['epss-head'].textContent, normal.TEXT[lang].epssHead);
    assert.equal(nodes['epss-head'].title, normal.TEXT[lang].epssNote);
    assert.equal(nodes['epss-line'].textContent, normal.TEXT[lang].epssLine); // the one short visible line
    const items = nodes['epss-list'].children.map((li) => li.children[0]);
    assert.deepEqual(items.map((a) => a.href), [3, 4, 5, 6, 7].map((n) => `#i=CVE-2026-9${n}`));
    assert.deepEqual(items.map((a) => a.children[0].textContent), [3, 4, 5, 6, 7].map((n) => `CVE-2026-9${n}`));
    assert.ok(items.every((a) => badgeOf(a).childNodes[0].textContent === `+40${{ ko: '%p', en: ' pts', ja: 'pt' }[lang]}`), lang);
  }
  // not the Highlights': the block reads none of them, and render() hands it nothing
  assert.doesNotMatch(decl('epssBlock'), /highlight/i);
  assert.match(decl('render'), /\n  epssBlock\(\);\n/);
  // loading, or any filter (a search, a picked Product, each panel condition): none
  for (const [why, change] of [['loading', { updated: null }], ['search', { filter: { ...none, query: 'ssh' } }], ['product', { filter: { ...none, picks: ['openbsd:openssh'] } }],
    ['os', { filter: { ...none, picks: ['os:linux'] } }], ['risk', { filter: { ...none, risk: ['highest'] } }], ['kev', { filter: { ...none, kev: true } }],
    ['date', { filter: { ...none, from: '2026-11-01' } }], ['cvss', { filter: { ...none, cvssMin: 9 } }], ['cve', { filter: { ...none, cve: 'yes' } }], ['link kind', { filter: { ...none, has: ['advisory'] } }]]) {
    Object.assign(normal.ctx, { updated: '2026-12-13T00:00:00Z', filter: none }, change);
    normal.epssBlock();
    assert.equal(nodes['epss-rises'].hidden, true, why);
    assert.equal(nodes['epss-list'].children.length, 0, why);
  }
  // no arrow or other symbol in what the block, the badge and 읽는 법's entry say
  for (const lang of LANGS) {
    const t = normal.TEXT[lang];
    assert.doesNotMatch([t.epssHead, t.epssNote, t.epssLine, t.epssKey, ...Object.values(BOARD.epssWords(BOARD.epssRiseOf(RISE), lang))].join(' '), SYMBOLS, lang);
  }
});

// The 필터 badge leaves by its own animation (countLeave), driven from render whatever cleared the conditions, then
// hides; a count back before it ends cancels it. Not reached here: what a browser shows inside the Board's View
// Transition.
test('the 필터 badge shrinks out by its own animation, then hides; reduced motion only fades it', async () => {
  for (const reduced of [false, true]) {
    let frames = null;
    let cancelled = 0;
    const badge = { hidden: false, leaving: null, animate: (f) => { frames = f; return { finished: Promise.resolve(), cancel: () => { cancelled += 1; } }; } };
    const { countLeave } = runInNewContext(`${decl('countLeave')}\n({ countLeave })`, { reducedMotion: { matches: reduced }, EASE_EXIT: 'ease-in' });
    countLeave(badge);
    assert.equal(badge.hidden, false); // keeps its number while it goes
    countLeave(badge); // a second redraw meanwhile starts nothing new
    await new Promise((done) => setTimeout(done));
    assert.equal(badge.hidden, true);
    assert.equal(cancelled, 1); // its end state lets go once hidden
    assert.deepEqual(JSON.parse(JSON.stringify(frames)), reduced ? [{ opacity: 1 }, { opacity: 0 }] : [{ opacity: 1, scale: '1' }, { opacity: 0, scale: '0.6' }]);
  }
  // render() hands the badge to countLeave when the count is 0, and cancels a leaving one when a count is back
  assert.match(decl('render'), /\} else countLeave\(\$\('filter-count'\)\);/);
  assert.match(decl('render'), /\$\('filter-count'\)\.leaving\?\.cancel\(\);/);
});

// The field's × clears the search only (picks and conditions stay, and the saved filter with them) and shows while
// the field holds text. The click handler is a statement, not a declaration, so its source is read here; the click
// itself is not run.
test('the search field\'s clear takes only the search text, never the picks or the panel\'s conditions', () => {
  const at = app.indexOf("$('search-clear').addEventListener('click'");
  const handler = app.slice(at, app.indexOf('\n});\n', at));
  assert.match(handler, /update\(\{ query: '' \}\)/);
  assert.doesNotMatch(handler, /NO_FILTER|PANEL_EMPTY|picks/);
  assert.match(decl('barEnd'), /\$\('search-clear'\)\.hidden = !\$\('search'\)\.value;/);
  const html = readFileSync(new URL('../web/index.html', import.meta.url), 'utf8');
  assert.match(html, /id="search-clear" class="clear" type="button" data-t-aria="clearSearch"/);
});

// board/others.json landing inside the view switch's 120 ms fade (app.mjs ensureOthers, swapPanel): the open panel is
// drawn anew by body.refill in the view just picked, and swapPanel's own draw, which sets .details.easy, then finds its
// .p-top gone. The refill sets the class as a new row would.
test('a panel refilled after its view switched wears the new view\'s class', () => {
  const draw = boardView('normal');
  const doc = DOCS['a command'];
  const pick = BOARD.tagFilters(doc, 'ko').find((x) => x.kind !== 'os').pick;
  const [li] = draw.drawn(doc, 'ko');
  const body = li.querySelector('.details');
  assert.ok(!body.classList.contains('easy') && body.childElementCount, 'opened in the Normal view');
  Object.assign(body, { isConnected: true, hidden: false });
  Object.assign(draw.ctx, { held: null, productCounts: { counts: { [pick]: 5 } }, easyRows: { has: () => true } }); // the switch pressed, then the counts
  body.refill();
  assert.ok(body.classList.contains('easy'));
  draw.ctx.easyRows = { has: () => false };
  body.refill();
  assert.ok(!body.classList.contains('easy'));
});

// Five conditions in view and the rest folded, in both views; in the Normal view of more than twelve CVEs
// a line under them says where the others are, and a CVE whose own line has not come says it is awaited, as the Incident page does.
test('the Board folds the conditions past five, and marks a big group\'s CVE whose condition is awaited', () => {
  const cves = Array.from({ length: 13 }, (_, n) => `CVE-2026-${1000 + n}`);
  const doc = made({}, { conditions: cves.slice(0, 7).map((cve, n) => `${cve}: condition ${n}`), easy_conditions: [],
    cve_lines: cves.slice(0, 12).map((cve) => ({ cve, text: 'a line' })) }, { cves, lines_pending: true, cve_texts: { [cves[12]]: 'A flaw.' } });
  for (const name of ['normal', 'easy']) {
    const view = boardView(name);
    for (const lang of LANGS) {
      const panel = findClass(view.drawn(doc, lang)[0], 'details');
      const all = (n) => (typeof n === 'string' ? [] : [n, ...n.childNodes.flatMap(all)]);
      const lists = all(panel).filter((c) => c.names.has('cond-list'));
      assert.deepEqual(lists.map((l) => l.children.length), [5, 2], `${name} ${lang}`);
      assert.equal(panel.textContent.includes(WORDS[lang].conditionsRest), name === 'normal', `${name} ${lang}`);
      assert.equal(panel.textContent.split(WORDS[lang].conditionPending).length - 1, name === 'normal' ? 1 : 0, `${name} ${lang}`);
    }
  }
});
