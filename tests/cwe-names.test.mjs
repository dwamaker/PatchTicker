// The weakness type in the reader's language: web/cwe-names.mjs names an id of MITRE's view 1003 in Korean and
// Japanese; the record's English text stays for an id outside it and on the English page.
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';
import { CWE_NAMES } from '../web/cwe-names.mjs';
import { pageResponse } from '../edge/page.mjs';

// MITRE's CWE view 1003 (Weaknesses for Simplified Mapping of Published Vulnerabilities), its 130 ids.
const VIEW_1003 = `20 22 59 74 77 78 79 88 89 91 94 116 119 120 125 129 131 134 178 190 191 193 200 203 209 212 252 269 273 276 281 287 290
  294 295 306 307 311 312 319 326 327 330 331 335 338 345 346 347 352 354 362 367 369 384 400 401 404 407 415 416 425 426 427
  428 434 436 444 459 470 476 494 502 521 522 532 552 565 601 610 611 613 617 639 640 662 665 667 668 669 670 672 674 681 682
  697 704 706 732 754 755 763 770 772 776 787 798 824 829 834 835 838 843 862 863 908 909 913 916 917 918 920 922 924 1021
  1188 1236 1284 1321 1333`.split(/\s+/).map((n) => `CWE-${n}`);

test('the table names the 130 ids of view 1003 in Korean and Japanese, plain text only', () => {
  assert.equal(VIEW_1003.length, 130);
  const ids = Object.keys(CWE_NAMES);
  const extra = '23 36 121 122 126 130 170 197 250 284 285 356 359 497 653 822 923 1220 1230 1390'.split(' ').map((n) => `CWE-${n}`);
  assert.deepEqual([...ids].sort(), [...VIEW_1003, ...extra].sort());
  for (const [id, names] of Object.entries(CWE_NAMES)) {
    assert.match(id, /^CWE-\d+$/);
    assert.deepEqual(Object.keys(names), ['ko', 'ja'], id);
    for (const name of [names.ko, names.ja]) {
      assert.ok(typeof name === 'string' && name.trim() === name && name, id);
      assert.doesNotMatch(name, /[<\uE000-\uF8FF]/, id); // no tag, no private-use mark
    }
  }
});

// The Board's opened row says 세부 정보 too, so the table is the Board's own (web/cwe-names.mjs), but its first load
// stays as it was: no script or page under web/ imports or preloads it; app.mjs asks for it once, by a dynamic
// import, the first time a row opens (ensureCwe); the Incident page's server code imports it.
test('the Board loads the table only when a row first opens: one dynamic import, no static one, no preload', () => {
  const dynamic = /import\(\s*['"]\.\/cwe-names\.mjs['"]\s*\)/g;
  for (const name of readdirSync(new URL('../web/', import.meta.url)).filter((n) => /\.(m?js|html)$/.test(n) && n !== 'cwe-names.mjs')) {
    const text = readFileSync(new URL(`../web/${name}`, import.meta.url), 'utf8');
    assert.doesNotMatch(text, /(?:from\s*|import\s+|modulepreload[^>]*)['"][^'"]*cwe-names/, name);
    assert.equal((text.match(dynamic) || []).length, name === 'app.mjs' ? 1 : 0, name);
  }
  assert.match(readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8'), /const ensureCwe = \(\) => \(cweAsked \|\|= import\('\.\/cwe-names\.mjs'\)/);
  assert.match(readFileSync(new URL('../edge/page.mjs', import.meta.url), 'utf8'), /import \{ CWE_NAMES \} from '\.\.\/web\/cwe-names\.mjs';/);
});

// The sentence word for word, as the page draws it: in Korean and Japanese an id of the table is the id, unbroken and
// regular, then its name strong, with no brackets and no English text; an id outside it as before (the id strong, the
// record's text in brackets, marked English), in a list with table ids too; English as before in every case.
const store = (docs) => ({ get: async (key) => { const all = { 'vendors.json': {}, ...docs }; return Object.hasOwn(all, key) ? { text: async () => JSON.stringify(all[key]) } : null; } });
const DOC = { id: 'CVE-2026-123158', cves: ['CVE-2026-123158'], first_seen: '2026-11-06T00:46:00Z', published: '2026-11-05T10:00:00Z', cvss: 9.8,
  brief: { text: 'b' }, mentions: [], products: [], summary: { incident: true, products: [], platforms: [],
    ko: { title: 't', summary: 's', conditions: [], mitigation: 'm' }, en: { title: 't', summary: 's', conditions: [], mitigation: 'm' } } };
const cweLine = async (cwes, lang) => {
  const doc = { ...DOC, cve_facts: { 'CVE-2026-123158': { cwes: cwes.map(([cweId, description]) => ({ cweId, description, lang: 'en', type: 'CWE' })) } } };
  const html = await (await pageResponse(store({ 'pages/CVE-2026-123158.json': doc }), lang, 'CVE-2026-123158', Date.parse('2026-11-09T12:00:00Z'))).text();
  return /(?:CVE 기록의 취약점 유형은|The CVE record gives|CVE レコードの脆弱性タイプは)[^\n]*?(?:입니다\.|\.|です。)(?=<\/p>| [A-Z]|$)/.exec(html.split('<h2 class="sec-head">')[5] || html)?.[0];
};
const nw = (id) => `<span class="nw" translate="no">${id}</span>`;
test('the CWE sentence names a table id in Korean and Japanese, and keeps the record\'s text elsewhere', async () => {
  const one = [['CWE-287', 'CWE-287 Improper Authentication']];
  assert.equal(await cweLine(one, 'ko'), `CVE 기록의 취약점 유형은 ${nw('CWE-287')} <strong>부적절한 인증</strong>입니다.`);
  assert.equal(await cweLine(one, 'ja'), `CVE レコードの脆弱性タイプは ${nw('CWE-287')} <strong>不適切な認証</strong>です。`);
  assert.equal(await cweLine(one, 'en'), `The CVE record gives the weakness type as <strong>${nw('CWE-287')}</strong> (Improper Authentication).`);
  // several, one name holding brackets (CWE-79)
  const two = [...one, ['CWE-79', "CWE-79 Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')"]];
  assert.equal(await cweLine(two, 'ko'), `CVE 기록의 취약점 유형은 ${nw('CWE-287')} <strong>부적절한 인증</strong>, ${nw('CWE-79')} <strong>크로스사이트 스크립트(XSS)</strong>입니다.`);
  assert.equal(await cweLine(two, 'ja'), `CVE レコードの脆弱性タイプは ${nw('CWE-287')} <strong>不適切な認証</strong>、${nw('CWE-79')} <strong>${CWE_NAMES['CWE-79'].ja}</strong>です。`);
  assert.equal(await cweLine(two, 'en'), `The CVE record gives the weakness type as <strong>${nw('CWE-287')}</strong> (Improper Authentication), <strong>${nw('CWE-79')}</strong> (Improper Neutralization of Input During Web Page Generation (&apos;Cross-site Scripting&apos;)).`);
  // an id outside the table: as before, with its text marked English; in a list with a table id too
  const out = [['CWE-999', 'CWE-999 Record <text>']];
  assert.equal(await cweLine(out, 'ko'), `CVE 기록의 취약점 유형은 <strong>${nw('CWE-999')}</strong>(<span lang="en">Record &lt;text&gt;</span>)입니다.`);
  assert.equal(await cweLine([...one, ...out], 'ko'), `CVE 기록의 취약점 유형은 ${nw('CWE-287')} <strong>부적절한 인증</strong>, <strong>${nw('CWE-999')}</strong>(<span lang="en">Record &lt;text&gt;</span>)입니다.`);
  assert.equal(await cweLine([...one, ...out], 'ja'), `CVE レコードの脆弱性タイプは ${nw('CWE-287')} <strong>不適切な認証</strong>、<strong>${nw('CWE-999')}</strong> (<span lang="en">Record &lt;text&gt;</span>) です。`);
  // a record with no text: a table id is named all the same; an id outside the table is its id alone
  assert.equal(await cweLine([['CWE-287', '']], 'ko'), `CVE 기록의 취약점 유형은 ${nw('CWE-287')} <strong>부적절한 인증</strong>입니다.`);
  assert.equal(await cweLine([['CWE-999', '']], 'ko'), `CVE 기록의 취약점 유형은 <strong>${nw('CWE-999')}</strong>입니다.`);
  assert.equal(await cweLine([['CWE-999', '']], 'en'), `The CVE record gives the weakness type as <strong>${nw('CWE-999')}</strong>.`);
});
