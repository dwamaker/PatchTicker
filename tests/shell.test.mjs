// The sub-pages' shell: the Incident, product and day pages and the short notes are drawn with the Board's own parts
// from web/board.css, the one stylesheet every page links.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
import { dayResponse, daysResponse, productsResponse } from '../edge/lists.mjs';
import * as PAGE from '../edge/page.mjs';
import { note, pageResponse } from '../edge/page.mjs';
import { productResponse } from '../edge/product.mjs';

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
const NOW = Date.parse('2026-11-09T12:00:00Z');
const INCIDENT = {
  id: 'CVE-2026-123158', cves: ['CVE-2026-123158'], first_seen: '2026-11-06T00:46:00Z', published: '2026-11-05T10:00:00Z', cvss: 9.8,
  kev: true, kev_date: '2026-11-07', brief: { text: 'sshole', lead: 'https://www.openssh.com/txt/release-9.9p2' },
  mentions: [{ kind: 'advisory', url: 'https://www.openssh.com/txt/release-9.9p2', title: 'OpenSSH 9.9p2 release notes' }],
  products: [{ id: 'openbsd:openssh', name: 'OpenSSH' }],
  summary: { incident: true, products: ['OpenSSH'], fixed: '9.9p2',
    ko: { title: 'OpenSSH sshd 인증 우회', easy: '서버가 뚫릴 수 있습니다!', summary: 'musl 기반에서만 해당합니다.', mitigation: '9.9p2로 업데이트하세요.' },
    en: { title: 'OpenSSH sshd authentication bypass', easy: 'Servers can be broken into!', summary: 'Only musl-based systems.', mitigation: 'Update to 9.9p2.' } },
};
const ENTRY = { id: 'CVE-2026-123158', url: 'https://patchticker.com/i/CVE-2026-123158', first_seen: '2026-11-06T00:46:00Z', published: '2026-11-05T10:00:00Z',
  level: 'highest', exploited: true, cvss: 9.8, cve_count: 1, cves: ['CVE-2026-123158'], fixed: '9.9p2', title_en: 'Flaw', title_ko: '취약점' };
const PRODUCT = '3e96ab9cc2cec1ca';
const DOCS = { 'vendors.json': {}, 'pages/CVE-2026-123158.json': INCIDENT, [`check/p/${PRODUCT}.json`]: { product: 'OpenSSH', id: 'openbsd:openssh', incidents: [ENTRY] },
  'lists/index.json': { days: { '2026-11-06': 1 }, products: [] }, 'lists/d/2026-11-06.json': { day: '2026-11-06', incidents: [ENTRY] } };
const store = { get: async (key) => (Object.hasOwn(DOCS, key) ? { text: async () => JSON.stringify(DOCS[key]) } : null) };
// Every kind of sub-page the Functions draw: their responses, and as HTML.
async function responses(lang = 'ko') {
  return { incident: await pageResponse(store, lang, 'CVE-2026-123158', NOW), product: await productResponse(store, lang, PRODUCT),
    day: await dayResponse(store, lang, '2026-11-06'), days: await daysResponse(store, lang), products: await productsResponse(store, lang),
    licenses: PAGE.licensesResponse?.(lang), note: note(lang, 404, 'Gone. Really.', ['<a href="/">home</a>']) };
}
async function pages(lang = 'ko') {
  const all = await responses(lang);
  for (const [kind, res] of Object.entries(all)) assert.equal(res?.status, kind === 'note' ? 404 : 200, kind);
  return Object.fromEntries(await Promise.all(Object.entries(all).map(async ([kind, res]) => [kind, await res.text()])));
}
const styles = (html) => [...html.matchAll(/<style>([\s\S]*?)<\/style>/g)].map((m) => m[1]).join('\n');

// The list and day pages kept the old card (a 3px Risk edge, 10px corners) and the pages their own buttons (an
// outline, 8px corners) and language menu (10px corners, a shadow of its own).
test('the sub-pages draw no side edge, take their corners and lifts from the tokens, and draw their links as the house button', async () => {
  const drawn = { ...await pages(), '404.html': read('web/404.html') };
  for (const [kind, html] of Object.entries(drawn)) {
    const css = styles(html);
    assert.doesNotMatch(css, /border-(left|right|inline-start|inline-end)(-color)?\s*:/, `${kind}: a side edge`); // risk is said by the sign
    for (const [rule, value] of css.matchAll(/border-radius:\s*([^;}]+)/g)) assert.match(value.trim(), /^var\(--r-[a-z]+\)$/, `${kind}: ${rule}`);
    for (const [rule, value] of css.matchAll(/box-shadow:\s*([^;}]+)/g)) assert.match(value.trim(), /^(none|var\(--lift-[a-z]+\))$/, `${kind}: ${rule}`);
    assert.doesNotMatch(css, /\.links a[\s,:{]/, `${kind}: a button rule of its own`);
  }
  const board = read('web/board.css');
  const rule = (selector) => board.split('\n').find((line) => line.startsWith(selector));
  assert.ok(rule('.btn, .links a {'), 'the house button rule draws the pages\' links'); // one source, as the share buttons
  assert.match(board, /\.btn:hover:where\(:not\(\[aria-disabled="true"\]\)\), \.links a:hover \{/);
  // the language menu is the Board's ghost button and dropdown, its current language ticked as on the Board
  for (const [kind, html] of Object.entries(await pages('en'))) {
    if (kind === 'note') continue;
    const menu = html.split('<details class="langs">')[1].split('</details>')[0];
    assert.match(menu, /^<summary class="btn lang" aria-label="Language: English">/, kind);
    assert.match(menu, /<\/summary><div class="menu"><ul><li><a class="mi" href="[^"]*" hreflang="ko" lang="ko">한국어<\/a><\/li>/, kind);
    assert.match(menu, /<a class="mi" href="[^"]*" hreflang="en" lang="en" aria-current="page">English<\/a>/, kind);
  }
  assert.match(board, /\.langs \.mi:is\(\[aria-current="true"\], \[aria-current="page"\]\)/);
});

// The Incident, product and day pages forgot the theme and text size a reader chose on the Board. A script in the
// head reads them before the first paint, as the Board's own head script does. Runs a head script against a stored
// choice; what it left on the page.
function choose(script, saved, theme = undefined) {
  const metas = [{ content: '#f4f5f7' }, { content: '#121417' }];
  const html = { dataset: theme ? { theme } : {}, props: {}, style: { setProperty(k, v) { html.props[k] = String(v); } } };
  const localStorage = saved === null ? { getItem() { throw new Error('storage off'); } } : { getItem: (k) => (Object.hasOwn(saved, k) ? saved[k] : null) };
  runInNewContext(script, { localStorage, document: { documentElement: html, querySelectorAll: (q) => (q === 'meta[name=theme-color]' ? metas : []) } });
  return { theme: html.dataset.theme, ts: html.props['--ts'], metas: metas.map((m) => m.content) };
}

test('the sub-pages take the stored theme and text size before the first paint, by a script the policy allows', async () => {
  for (const [kind, res] of Object.entries(await responses())) {
    const html = await res.text();
    const head = html.split('</head>')[0];
    const inline = [...html.matchAll(/<script>([^<]*)<\/script>/g)].map((m) => m[1]);
    const first = /<script>([^<]*)<\/script>/.exec(head)?.[1];
    assert.ok(first, `${kind}: no script in the head`);
    // in the head after both theme-color metas and before the stylesheet, so the page never paints in the other theme
    const at = head.indexOf(`<script>${first}</script>`);
    assert.ok(head.lastIndexOf('name="theme-color"') < at && at < head.indexOf('<link rel="stylesheet" href="/board.css">'), kind);
    assert.deepEqual(choose(first, { 'vr-theme': 'dark', 'vr-text-pct': '125' }), { theme: 'dark', ts: '1.25', metas: ['#121417', '#121417'] }, kind);
    assert.deepEqual(choose(first, { 'vr-theme': 'light', 'vr-text-pct': '150' }), { theme: 'light', ts: '1.5', metas: ['#f4f5f7', '#f4f5f7'] }, kind);
    assert.deepEqual(choose(first, { 'vr-theme': 'blue', 'vr-text-pct': '300' }), { theme: undefined, ts: undefined, metas: ['#f4f5f7', '#121417'] }, kind);
    assert.deepEqual(choose(first, {}), { theme: undefined, ts: undefined, metas: ['#f4f5f7', '#121417'] }, kind); // the system's
    assert.deepEqual(choose(first, null), { theme: undefined, ts: undefined, metas: ['#f4f5f7', '#121417'] }, kind); // no storage: no error
    if (kind === 'note') continue; // the short notes are sent with no policy
    const allowed = res.headers.get('content-security-policy').match(/script-src ([^;]*)/)[1].split(' ');
    for (const s of inline) assert.ok(allowed.includes(`'sha256-${createHash('sha256').update(s).digest('base64')}'`), `${kind}: script-src lacks ${s.slice(0, 40)}`);
  }
  // every text size of the pages' own rules follows the chosen size (only font sizes read --ts: the layout stays)
  for (const [kind, res] of Object.entries(await responses('en'))) {
    for (const [decl] of styles(await res.text()).matchAll(/(?<![-\w])font(-size)?:[^;}]+/g)) assert.match(decl, /var\(--ts\)/, `${kind}: ${decl}`);
  }
});

const NVD = '<p lang="en">This product uses data from the NVD API but is not endorsed or certified by the NVD.</p>';
const MITRE = '<p lang="en">CVE&reg; records: Copyright &copy; 1999&ndash;2026, The MITRE Corporation. CVE is a registered trademark of The MITRE Corporation. CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE&reg;). Any copy you make for such purposes is authorized provided that you reproduce MITRE\'s copyright designation and this license in any such copy. <a href="https://www.cve.org/Legal/TermsOfUse">CVE Terms of Use</a></p>';
test('every footer is one link to the notices, which stand verbatim and in order on their own page', async () => {
  assert.equal(typeof PAGE.licensesResponse, 'function', 'the notices page');
  const words = { ko: ['/licenses', '라이선스', '데이터 라이선스'], en: ['/en/licenses', 'Licenses', 'Data licenses'], ja: ['/ja/licenses', 'ライセンス', 'データライセンス'] };
  const board = read('web/index.html').split('<footer>')[1];
  assert.ok(!board.includes('NVD API') && !board.includes('MITRE') && !board.includes('<details'), 'the Board: no notice text, no fold');
  assert.match(board, new RegExp(`<p class="foot-nav foot-lic">${Object.entries(words).map(([l, [path, label]]) => `<span lang="${l}"><a href="${path}">${label}</a></span>`).join('')}</p>`));
  for (const lang of ['ko', 'en', 'ja']) {
    const [path, label, title] = words[lang];
    const all = await pages(lang);
    const notices = all.licenses;
    assert.ok(notices.includes(NVD) && notices.includes(MITRE), `${lang}: the notices verbatim`);
    const at = (text) => notices.indexOf(text);
    assert.ok(at('</h1>') < at('<h2 class="sec-head">NVD</h2>') && at('<h2 class="sec-head">NVD</h2>') < at(NVD) && at(NVD) < at('<h2 class="sec-head">CVE</h2>')
      && at('<h2 class="sec-head">CVE</h2>') < at(MITRE) && at(MITRE) < at('<h2 class="sec-head">EPSS</h2>') && /<h2 class="sec-head">EPSS<\/h2><p>[^<]*FIRST[^<]*first\.org\/epss/.test(notices), `${lang}: the order`);
    assert.match(notices, new RegExp(`<title>${title} · Patch Ticker</title>[\\s\\S]*<h1>${title}</h1><div class="notices"><p>(?:[^<]|<span translate="no">Patch Ticker</span>)+</p><h2`), lang);
    assert.match(notices, /<meta name="robots" content="noindex">/);
    assert.ok(!notices.includes('<footer>') && !notices.includes(`>${label}</a>`), `${lang}: no 라이선스 link to itself (its language menu names it, as every page's does)`);
    for (const [kind, html] of Object.entries(all)) {
      if (kind === 'licenses') continue;
      assert.equal(html.split('<footer>')[1].split('</footer>')[0], `<div class="wrap"><p><a href="${path}">${label}</a></p></div>`, `${lang} ${kind}`);
      assert.ok(!html.includes('This product uses data from the NVD API') && !html.includes('The MITRE Corporation'), `${lang} ${kind}: the full notices`);
    }
    assert.equal((await responses(lang)).licenses.headers.get('content-security-policy'), PAGE.PAGE_CSP);
  }
});

// Windows' Malgun Gothic has two weights, so the design's 700/600/400 steps flattened. Pretendard Variable is
// self-hosted as the release's own dynamic subset: one @font-face per chunk, each with its unicode-range, so a page
// fetches only the chunks its characters need; swapped in when they arrive; the stack already leads with it. The
// rules are the release CSS (kept unserved in tests/fixtures/pretendard-1.3.9/), URLs on the site's own path; the
// versioned folder is cached for a year, immutable. Both policies allow fonts from the site only.
test('board.css self-hosts Pretendard Variable as the release dynamic subset, first in the stack, with its licence', () => {
  const css = read('web/board.css');
  const dir = 'web/fonts/pretendard-1.3.9';
  assert.match(read('web/_headers'), /^\/fonts\/pretendard-1\.3\.9\/\*\n {2}Cache-Control: public, max-age=31536000, immutable$/m);
  const upstream = [...read('tests/fixtures/pretendard-1.3.9/pretendardvariable-dynamic-subset.css').matchAll(/subset\.(\d+)\.woff2\)[^;]*;\s*unicode-range: ([^;]+);/g)]
    .map((m) => [m[1], m[2]]);
  assert.equal(upstream.length, 92);
  const faces = [...css.matchAll(/@font-face\s*\{([^}]*)\}/g)].map((m) => Object.fromEntries(m[1].split(';').map((d) => d.trim())
    .filter(Boolean).map((d) => [d.slice(0, d.indexOf(':')).trim(), d.slice(d.indexOf(':') + 1).trim()])));
  assert.deepEqual(faces, upstream.map(([n, range]) => ({ 'font-family': '"Pretendard Variable"',
    src: `url("/fonts/pretendard-1.3.9/PretendardVariable.subset.${n}.woff2") format("woff2")`,
    'font-weight': '45 920', 'font-display': 'swap', 'unicode-range': range })));
  const chunks = readdirSync(new URL(`../${dir}`, import.meta.url)).filter((f) => f.endsWith('.woff2'));
  assert.deepEqual(chunks.sort(), upstream.map(([n]) => `PretendardVariable.subset.${n}.woff2`).sort());
  for (const f of chunks) assert.equal(readFileSync(new URL(`../${dir}/${f}`, import.meta.url)).subarray(0, 4).toString('latin1'), 'wOF2', f);
  assert.match(css, /^\s*--sans: "Pretendard Variable", /m);
  assert.match(read('web/fonts/LICENSE.txt'), /SIL Open Font License, Version 1\.1/);
});
